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

package v1alpha1

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	authorizationv1 "k8s.io/api/authorization/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	webserversv1alpha1 "github.com/web-servers/jws-operator/api/v1alpha1"
	"github.com/web-servers/jws-operator/internal/controller"
)

// nolint:unused
// log is for logging in this package.
var webserverlog = logf.Log.WithName("webserver-resource")

// SetupWebServerWebhookWithManager registers the webhook for WebServer in the manager.
func SetupWebServerWebhookWithManager(mgr ctrl.Manager) error {
	isOpenShift := controller.IsOpenShift(mgr.GetConfig())
	webserverlog.Info("Setting up the WebServer validating webhook", "isOpenShift", isOpenShift)
	return ctrl.NewWebhookManagedBy(mgr, &webserversv1alpha1.WebServer{}).
		WithValidator(&WebServerCustomValidator{
			Client:      mgr.GetClient(),
			IsOpenShift: isOpenShift,
		}).
		Complete()
}

// TODO(user): EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!

// TODO(user): change verbs to "verbs=create;update;delete" if you want to enable deletion validation.
// NOTE: The 'path' attribute must follow a specific pattern and should not be modified directly here.
// Modifying the path for an invalid path can cause API server errors; failing to locate the webhook.
// +kubebuilder:webhook:path=/validate-web-servers-org-v1alpha1-webserver,mutating=false,failurePolicy=fail,sideEffects=None,groups=web.servers.org,resources=webservers,verbs=create;update;delete,versions=v1alpha1,name=vwebserver-v1alpha1.kb.io,admissionReviewVersions=v1

// WebServerCustomValidator struct is responsible for validating the WebServer resource
// when it is created, updated, or deleted.
//
// NOTE: The +kubebuilder:object:generate=false marker prevents controller-gen from generating DeepCopy methods,
// as this struct is used only for temporary operations and does not need to be deeply copied.
type WebServerCustomValidator struct {
	// Client is used to submit SubjectAccessReviews when authorizing privileged
	// fields such as spec.tlsConfig.routeHostname. It may be nil, in which case
	// the authorization check fails closed.
	Client client.Client
	// IsOpenShift tells whether the cluster is OpenShift. The routeHostname
	// authorization check only applies there, since Routes are only created on
	// OpenShift.
	IsOpenShift bool
}

type AppRegistry struct {
	mu      sync.RWMutex
	allApps map[string][]WebApp
}

type WebApp struct {
	WebServerName string
	AppName       string
}

var _ admission.Validator[*webserversv1alpha1.WebServer] = &WebServerCustomValidator{}
var registry = AppRegistry{
	allApps: make(map[string][]WebApp),
}

// ValidateCreate implements admission.Validator so a webhook will be registered for the type WebServer.
func (v *WebServerCustomValidator) ValidateCreate(ctx context.Context, webserver *webserversv1alpha1.WebServer) (admission.Warnings, error) {
	webserverlog.Info("Validation for WebServer upon creation", "name", webserver.GetName())

	printWebServer(webserver)

	if err := v.checkRouteHostname(ctx, nil, webserver); err != nil {
		return nil, err
	}

	return checkApplicationName(webserver)
}

// ValidateUpdate implements admission.Validator so a webhook will be registered for the type WebServer.
func (v *WebServerCustomValidator) ValidateUpdate(ctx context.Context, oldWebserver, webserver *webserversv1alpha1.WebServer) (admission.Warnings, error) {
	webserverlog.Info("Validation for WebServer upon update", "name", webserver.GetName())

	printWebServer(webserver)

	if err := v.checkRouteHostname(ctx, oldWebserver, webserver); err != nil {
		return nil, err
	}

	return checkApplicationName(webserver)
}

// ValidateDelete implements admission.Validator so a webhook will be registered for the type WebServer.
func (v *WebServerCustomValidator) ValidateDelete(_ context.Context, webserver *webserversv1alpha1.WebServer) (admission.Warnings, error) {
	webserverlog.Info("Validation for WebServer upon deletion", "name", webserver.GetName())

	list := registry.allApps[webserver.Namespace]
	for i, web := range list {
		if web.WebServerName == webserver.Name {
			// Remove the item by slicing around it
			registry.allApps[webserver.Namespace] = append(list[:i], list[i+1:]...)
			break
		}
	}

	return nil, nil
}

// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create

// customRouteHost returns the value the controller would put in route.spec.host
// for the given WebServer, or "" when the controller generates the hostname
// itself (via route.spec.subdomain) or creates no Route at all.
//
// It mirrors the controller: webserver_controller.go picks the plain or the
// passthrough Route, and templates.go generateRoute/generateSecureRoute decide
// whether spec.host is set.
func customRouteHost(webserver *webserversv1alpha1.WebServer) string {
	hostname := webserver.Spec.TLSConfig.RouteHostname

	// "NONE" means no Route at all, "" means a generated subdomain.
	if hostname == "" || hostname == "NONE" {
		return ""
	}

	// A "tls" prefix selects the passthrough Route, whose host is the value
	// with the "tls:" prefix stripped. Values of 3 characters or less carry no
	// host (generateSecureRoute).
	if strings.HasPrefix(hostname, "tls") {
		if len(hostname) <= 3 {
			return ""
		}
		return hostname[4:]
	}

	return hostname
}

// checkRouteHostname makes sure that the user submitting the WebServer is
// allowed to pick the hostname of the Route the operator creates on their
// behalf. The operator's service account holds "create" on
// routes/custom-host, a privilege that namespace-scoped edit/admin
// deliberately lack on OpenShift; without this check any user able to create a
// WebServer could have the operator claim an arbitrary hostname on the cluster
// router for them.
//
// oldWebserver is nil on creation. On update the check only runs when the
// effective hostname changes, which mirrors how OpenShift itself authorizes
// routes/custom-host.
func (v *WebServerCustomValidator) checkRouteHostname(ctx context.Context, oldWebserver, webserver *webserversv1alpha1.WebServer) error {
	// Routes, and hence custom hostnames, only exist on OpenShift.
	if !v.IsOpenShift {
		return nil
	}

	host := customRouteHost(webserver)
	if host == "" {
		return nil
	}

	// The hostname is unchanged, so it was authorized when it was first set.
	if oldWebserver != nil && customRouteHost(oldWebserver) == host {
		return nil
	}

	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return fmt.Errorf("spec.tlsConfig.routeHostname: cannot authorize the request: %w", err)
	}

	namespace := req.Namespace
	if namespace == "" {
		namespace = webserver.Namespace
	}

	if v.Client == nil {
		return errors.New("spec.tlsConfig.routeHostname: cannot authorize the request: no API client configured")
	}

	extra := make(map[string]authorizationv1.ExtraValue, len(req.UserInfo.Extra))
	for key, value := range req.UserInfo.Extra {
		extra[key] = authorizationv1.ExtraValue(value)
	}

	review := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   req.UserInfo.Username,
			UID:    req.UserInfo.UID,
			Groups: req.UserInfo.Groups,
			Extra:  extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace:   namespace,
				Verb:        "create",
				Group:       "route.openshift.io",
				Resource:    "routes",
				Subresource: "custom-host",
			},
		},
	}

	if err := v.Client.Create(ctx, review); err != nil {
		return fmt.Errorf("spec.tlsConfig.routeHostname: cannot authorize the request: %w", err)
	}

	if !review.Status.Allowed || review.Status.Denied {
		webserverlog.Info("Denied a WebServer setting a custom route hostname",
			"user", req.UserInfo.Username, "namespace", namespace, "host", host, "reason", review.Status.Reason)
		return fmt.Errorf(
			"spec.tlsConfig.routeHostname: user %q is not allowed to set the hostname %q: it requires the \"create\" permission on \"routes/custom-host\" in the %q namespace; leave routeHostname empty to let the operator generate a hostname",
			req.UserInfo.Username, host, namespace)
	}

	return nil
}

func printWebServer(webserver *webserversv1alpha1.WebServer) {
	fmt.Printf("name: %s\n", webserver.Name)
	fmt.Printf("applicationName: %s\n", webserver.Spec.ApplicationName)
	fmt.Printf("namespace: %s\n", webserver.Namespace)
}

func checkApplicationName(webserver *webserversv1alpha1.WebServer) (admission.Warnings, error) {
	// Acquire a Write Lock immediately
	registry.mu.Lock()
	// Ensure the lock is released when the function exits
	defer registry.mu.Unlock()

	appName := webserver.Spec.ApplicationName
	webserverName := webserver.Name
	namespace := webserver.Namespace

	list := registry.allApps[namespace]

	for i := range list {
		// Webserver is managing existing app - OK
		if list[i].WebServerName == webserverName && list[i].AppName == appName {
			return nil, nil
		}

		// Webserver updated app name - need to search whether app name is available in that namespace
		if list[i].WebServerName == webserverName && list[i].AppName != appName {
			for j := range list {
				if list[j].AppName == appName {
					// Application name already used - return error
					return nil, errors.New("application name is already used")
				}
			}
			// Application name can be used
			list[i].AppName = appName
			return nil, nil
		}

		// Application name is used by other webserver
		if list[i].WebServerName != webserverName && list[i].AppName == appName {
			return nil, errors.New("application name is already used")
		}
	}

	// Application name can be used
	registry.allApps[namespace] = append(registry.allApps[namespace], WebApp{WebServerName: webserverName, AppName: appName})

	return nil, nil
}
