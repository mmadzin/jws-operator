/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	routev1 "github.com/openshift/api/route/v1"
	webserversv1alpha1 "github.com/web-servers/jws-operator/api/v1alpha1"
	"github.com/web-servers/jws-operator/test/utils"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The operator holds "create" on routes/custom-host, a privilege OpenShift
// withholds from the namespace-scoped edit and admin roles, and it stamps
// spec.tlsConfig.routeHostname into route.spec.host on the user's behalf. These
// tests check on a live cluster that a user who does not hold that privilege
// cannot borrow it through a WebServer, and that a user who does hold it can
// still use the feature.
//
// Both identities are ServiceAccounts the test impersonates, so the suite's own
// kubeconfig needs permission to impersonate users (cluster-admin has it).
var _ = Describe("WebServerControllerTest", Ordered, func() {
	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	Context("RouteHostnameAuthorizationTest", Ordered, func() {
		const (
			tenantSAName     = "route-authz-tenant"
			privilegedSAName = "route-authz-privileged"

			probeServiceName = "route-authz-probe"
			probeRouteName   = "route-authz-probe"

			generatedAppName  = "route-authz-generated"
			privilegedAppName = "route-authz-privileged-app"
		)

		var (
			tenantClient     client.Client
			privilegedClient client.Client

			// appsDomain is the cluster's ingress domain, learned from a probe Route.
			appsDomain string
			// squattedHost is the hostname an unprivileged tenant must not be able to claim.
			squattedHost string
			// allowedHost is the hostname a privileged user is expected to claim successfully.
			allowedHost string

			createdWebServers []*webserversv1alpha1.WebServer
		)

		// webServerWithHostname builds a minimal WebServer carrying the given
		// routeHostname. An empty hostname leaves the operator to generate one.
		webServerWithHostname := func(name, routeHostname string) *webserversv1alpha1.WebServer {
			return &webserversv1alpha1.WebServer{
				TypeMeta: metav1.TypeMeta{
					Kind:       "WebServer",
					APIVersion: "web.servers.org/v1alpha1",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: namespace,
				},
				Spec: webserversv1alpha1.WebServerSpec{
					ApplicationName: name,
					Replicas:        1,
					TLSConfig: webserversv1alpha1.TLSConfig{
						RouteHostname: routeHostname,
					},
					WebImage: &webserversv1alpha1.WebImageSpec{
						ApplicationImage: testImg,
					},
				},
			}
		}

		// impersonatingClient returns a client acting as the given ServiceAccount.
		impersonatingClient := func(serviceAccount string) client.Client {
			impersonated := rest.CopyConfig(cfg)
			// BeforeSuite points cfg at the core API group for its RESTClient;
			// clear that so controller-runtime can route every group itself.
			impersonated.GroupVersion = nil
			impersonated.APIPath = ""
			impersonated.NegotiatedSerializer = nil
			impersonated.Impersonate = rest.ImpersonationConfig{
				UserName: fmt.Sprintf("system:serviceaccount:%s:%s", namespace, serviceAccount),
				Groups: []string{
					"system:authenticated",
					"system:serviceaccounts",
					"system:serviceaccounts:" + namespace,
				},
			}

			impersonatingClient, err := client.New(impersonated, client.Options{Scheme: scheme.Scheme})
			Expect(err).NotTo(HaveOccurred(), "could not build a client impersonating %s", serviceAccount)
			return impersonatingClient
		}

		// grantRole creates a ServiceAccount with a Role carrying the given rules.
		grantRole := func(serviceAccount string, rules []rbacv1.PolicyRule) {
			Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: serviceAccount, Namespace: namespace},
			})).Should(Succeed(), "could not create the %s ServiceAccount", serviceAccount)

			Expect(k8sClient.Create(ctx, &rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Name: serviceAccount, Namespace: namespace},
				Rules:      rules,
			})).Should(Succeed(), "could not create the %s Role", serviceAccount)

			Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: serviceAccount, Namespace: namespace},
				RoleRef: rbacv1.RoleRef{
					APIGroup: rbacv1.GroupName,
					Kind:     "Role",
					Name:     serviceAccount,
				},
				Subjects: []rbacv1.Subject{{
					Kind:      rbacv1.ServiceAccountKind,
					Name:      serviceAccount,
					Namespace: namespace,
				}},
			})).Should(Succeed(), "could not create the %s RoleBinding", serviceAccount)
		}

		// webServerRules mimics what namespace-scoped edit gets for this operator:
		// full control of WebServers and of Routes, but no routes/custom-host.
		webServerRules := []rbacv1.PolicyRule{
			{
				APIGroups: []string{"web.servers.org"},
				Resources: []string{"webservers"},
				Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
			},
			{
				APIGroups: []string{"route.openshift.io"},
				Resources: []string{"routes"},
				Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
			},
		}

		BeforeAll(func() {
			By("learning the cluster ingress domain from a probe Route")
			probeService := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: probeServiceName, Namespace: namespace},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{
						Name:       "http",
						Port:       int32(8080),
						TargetPort: intstr.FromInt(8080),
					}},
				},
			}
			Expect(k8sClient.Create(ctx, probeService)).Should(Succeed())

			probeRoute := &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{Name: probeRouteName, Namespace: namespace},
				Spec: routev1.RouteSpec{
					Subdomain: "probe",
					To: routev1.RouteTargetReference{
						Kind: "Service",
						Name: probeServiceName,
					},
				},
			}
			Expect(k8sClient.Create(ctx, probeRoute)).Should(Succeed())

			var probeHost string
			Eventually(func() bool {
				found := &routev1.Route{}
				if k8sClient.Get(ctx, types.NamespacedName{Name: probeRouteName, Namespace: namespace}, found) != nil {
					return false
				}
				probeHost = utils.GetHost(found)
				return probeHost != ""
			}, "2m", "1s").Should(BeTrue(), "the probe Route never got a hostname from the router")

			// probeHost is "probe.<apps domain>"; strip the subdomain we asked for.
			appsDomain = probeHost[len("probe."):]
			squattedHost = "route-authz-squat-" + namespace + "." + appsDomain
			allowedHost = "route-authz-allowed-" + namespace + "." + appsDomain
			_, _ = fmt.Fprintf(GinkgoWriter, "ingress domain %q, squatted host %q\n", appsDomain, squattedHost)

			By("creating an unprivileged tenant without routes/custom-host")
			grantRole(tenantSAName, webServerRules)
			tenantClient = impersonatingClient(tenantSAName)

			By("creating a privileged user holding routes/custom-host")
			grantRole(privilegedSAName, append(webServerRules, rbacv1.PolicyRule{
				APIGroups: []string{"route.openshift.io"},
				Resources: []string{"routes/custom-host"},
				Verbs:     []string{"create"},
			}))
			privilegedClient = impersonatingClient(privilegedSAName)
		})

		AfterAll(func() {
			for _, webServer := range createdWebServers {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, webServer))).Should(Succeed())
			}

			for _, name := range []string{tenantSAName, privilegedSAName} {
				meta := metav1.ObjectMeta{Name: name, Namespace: namespace}
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &rbacv1.RoleBinding{ObjectMeta: meta}))).Should(Succeed())
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &rbacv1.Role{ObjectMeta: meta}))).Should(Succeed())
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.ServiceAccount{ObjectMeta: meta}))).Should(Succeed())
			}

			probeMeta := metav1.ObjectMeta{Name: probeRouteName, Namespace: namespace}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &routev1.Route{ObjectMeta: probeMeta}))).Should(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: probeServiceName, Namespace: namespace},
			}))).Should(Succeed())
		})

		// These two specs are the control: they establish that the tenant really
		// is missing routes/custom-host and nothing else, so that a denial in the
		// specs below can only come from the hostname gate.
		It("ControlTenantCannotCreateRouteWithCustomHostDirectly", func() {
			err := tenantClient.Create(ctx, &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{Name: "route-authz-control-host", Namespace: namespace},
				Spec: routev1.RouteSpec{
					Host: squattedHost,
					To:   routev1.RouteTargetReference{Kind: "Service", Name: probeServiceName},
				},
			})
			Expect(err).To(HaveOccurred(), "the tenant must not be able to claim a custom hostname directly")
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected a Forbidden error, got: %v", err)
		})

		It("ControlTenantCanCreateRouteWithGeneratedHost", func() {
			route := &routev1.Route{
				ObjectMeta: metav1.ObjectMeta{Name: "route-authz-control-subdomain", Namespace: namespace},
				Spec: routev1.RouteSpec{
					Subdomain: "route-authz-control",
					To:        routev1.RouteTargetReference{Kind: "Service", Name: probeServiceName},
				},
			}
			Expect(tenantClient.Create(ctx, route)).Should(Succeed(),
				"the tenant should be able to create an ordinary Route, otherwise the control above proves nothing")
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, route))).Should(Succeed())
		})

		It("TenantCannotSetRouteHostname", func() {
			webServer := webServerWithHostname("route-authz-squat", squattedHost)

			err := tenantClient.Create(ctx, webServer)
			Expect(err).To(HaveOccurred(), "the tenant must not be able to set a custom route hostname")
			Expect(err.Error()).To(ContainSubstring("routes/custom-host"))
			Expect(err.Error()).To(ContainSubstring(squattedHost))

			By("checking that no Route was created for the rejected WebServer")
			Consistently(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{Name: "route-authz-squat", Namespace: namespace}, &routev1.Route{})
				return apierrors.IsNotFound(err)
			}, "15s", "3s").Should(BeTrue(), "a Route appeared for a WebServer that was rejected")
		})

		It("TenantCannotSetPassthroughRouteHostname", func() {
			webServer := webServerWithHostname("route-authz-squat-tls", "tls:"+squattedHost)

			err := tenantClient.Create(ctx, webServer)
			Expect(err).To(HaveOccurred(), "the tenant must not be able to set a passthrough route hostname")
			Expect(err.Error()).To(ContainSubstring("routes/custom-host"))
			// The gate authorizes the hostname the Route would actually carry,
			// which is the value past the "tls:" prefix.
			Expect(err.Error()).To(ContainSubstring(squattedHost))
		})

		It("TenantCanCreateWebServerWithGeneratedHostname", func() {
			webServer := webServerWithHostname(generatedAppName, "")
			Expect(tenantClient.Create(ctx, webServer)).Should(Succeed(),
				"leaving routeHostname empty must still work for an unprivileged tenant")
			createdWebServers = append(createdWebServers, webServer)

			By("checking the operator generated the hostname instead of taking one")
			route := &routev1.Route{}
			Eventually(func() bool {
				return k8sClient.Get(ctx, types.NamespacedName{Name: generatedAppName, Namespace: namespace}, route) == nil
			}, "2m", "1s").Should(BeTrue(), "the operator never created the Route")

			Expect(route.Spec.Subdomain).To(Equal(generatedAppName+"."+namespace),
				"the Route should use the operator-generated subdomain")
			Expect(route.Spec.Host).NotTo(Equal(squattedHost))
		})

		It("TenantCannotAddRouteHostnameByUpdate", func() {
			By("fetching the WebServer as the tenant")
			webServer := &webserversv1alpha1.WebServer{}
			Expect(tenantClient.Get(ctx, types.NamespacedName{Name: generatedAppName, Namespace: namespace}, webServer)).
				Should(Succeed())

			webServer.Spec.TLSConfig.RouteHostname = squattedHost
			err := tenantClient.Update(ctx, webServer)
			Expect(err).To(HaveOccurred(), "the tenant must not be able to add a custom hostname by update")
			Expect(err.Error()).To(ContainSubstring("routes/custom-host"))

			By("checking the existing Route still carries the generated hostname")
			route := &routev1.Route{}
			Consistently(func() string {
				if k8sClient.Get(ctx, types.NamespacedName{Name: generatedAppName, Namespace: namespace}, route) != nil {
					return ""
				}
				return route.Spec.Host
			}, "15s", "3s").ShouldNot(Equal(squattedHost))
		})

		It("PrivilegedUserCanSetRouteHostname", func() {
			webServer := webServerWithHostname(privilegedAppName, allowedHost)
			Expect(privilegedClient.Create(ctx, webServer)).Should(Succeed(),
				"a user holding routes/custom-host must still be able to set a hostname")
			createdWebServers = append(createdWebServers, webServer)

			By("checking the operator honoured the requested hostname")
			route := &routev1.Route{}
			Eventually(func() string {
				if k8sClient.Get(ctx, types.NamespacedName{Name: privilegedAppName, Namespace: namespace}, route) != nil {
					return ""
				}
				return route.Spec.Host
			}, "2m", "1s").Should(Equal(allowedHost))
		})

		It("PrivilegedUserCanUpdateAnExistingRouteHostname", func() {
			webServer := &webserversv1alpha1.WebServer{}
			Expect(privilegedClient.Get(ctx, types.NamespacedName{Name: privilegedAppName, Namespace: namespace}, webServer)).
				Should(Succeed())

			// An update that leaves the hostname alone must not need the privilege
			// re-checked, and must not be rejected.
			webServer.Spec.Replicas = 2
			Expect(privilegedClient.Update(ctx, webServer)).Should(Succeed(),
				"an update that does not touch the hostname should be admitted")
		})
	})
})
