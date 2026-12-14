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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	webserversorgv1alpha1 "github.com/web-servers/jws-operator/api/v1alpha1"
)

// sarRecorder captures the SubjectAccessReviews a validator submits and answers
// them with a fixed verdict, standing in for the API server's authorizer.
type sarRecorder struct {
	allowed  bool
	reviews  []*authorizationv1.SubjectAccessReview
	numCalls int
}

func (s *sarRecorder) client() client.Client {
	return fake.NewClientBuilder().
		WithScheme(clientgoscheme.Scheme).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
				review, ok := obj.(*authorizationv1.SubjectAccessReview)
				if !ok {
					return nil
				}
				s.numCalls++
				s.reviews = append(s.reviews, review.DeepCopy())
				review.Status = authorizationv1.SubjectAccessReviewStatus{Allowed: s.allowed}
				return nil
			},
		}).
		Build()
}

// testNamespace is the namespace the simulated tenant requests come from.
const testNamespace = "tenant"

// requestContext builds the context a validating webhook sees for a request
// made by the given user.
func requestContext(username string) context.Context {
	return admission.NewContextWithRequest(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Namespace: testNamespace,
			UserInfo: authenticationv1.UserInfo{
				Username: username,
				Groups:   []string{"system:authenticated"},
			},
		},
	})
}

func newWebServer(appName, namespace, routeHostname string) *webserversorgv1alpha1.WebServer {
	return &webserversorgv1alpha1.WebServer{
		ObjectMeta: metav1.ObjectMeta{Name: appName, Namespace: namespace},
		Spec: webserversorgv1alpha1.WebServerSpec{
			ApplicationName: appName,
			TLSConfig: webserversorgv1alpha1.TLSConfig{
				RouteHostname: routeHostname,
			},
		},
	}
}

var _ = Describe("WebServer Webhook", func() {
	var (
		obj       *webserversorgv1alpha1.WebServer
		oldObj    *webserversorgv1alpha1.WebServer
		validator WebServerCustomValidator
	)

	BeforeEach(func() {
		obj = &webserversorgv1alpha1.WebServer{}
		oldObj = &webserversorgv1alpha1.WebServer{}
		validator = WebServerCustomValidator{}
		Expect(validator).NotTo(BeNil(), "Expected validator to be initialized")
		Expect(oldObj).NotTo(BeNil(), "Expected oldObj to be initialized")
		Expect(obj).NotTo(BeNil(), "Expected obj to be initialized")
	})

	Context("When computing the hostname the operator would put in the Route", func() {
		It("Should report no custom hostname when the operator generates one itself", func() {
			Expect(customRouteHost(newWebServer("app", "ns", ""))).To(BeEmpty())
			Expect(customRouteHost(newWebServer("app", "ns", "NONE"))).To(BeEmpty())
			Expect(customRouteHost(newWebServer("app", "ns", "tls"))).To(BeEmpty())
		})

		It("Should report the hostname the Route would carry", func() {
			Expect(customRouteHost(newWebServer("app", "ns", "payments.example.com"))).
				To(Equal("payments.example.com"))
			Expect(customRouteHost(newWebServer("app", "ns", "tls:payments.example.com"))).
				To(Equal("payments.example.com"))
		})
	})

	Context("When a WebServer asks for a custom route hostname on OpenShift", func() {
		It("Should deny creation when the user cannot create routes/custom-host", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			obj = newWebServer("squatter", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateCreate(requestContext("alice"), obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("routes/custom-host"))

			Expect(recorder.numCalls).To(Equal(1))
			attributes := recorder.reviews[0].Spec.ResourceAttributes
			Expect(recorder.reviews[0].Spec.User).To(Equal("alice"))
			Expect(attributes.Namespace).To(Equal("tenant"))
			Expect(attributes.Verb).To(Equal("create"))
			Expect(attributes.Group).To(Equal("route.openshift.io"))
			Expect(attributes.Resource).To(Equal("routes"))
			Expect(attributes.Subresource).To(Equal("custom-host"))
		})

		It("Should deny a passthrough (tls:) hostname just the same", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			obj = newWebServer("squatter-tls", testNamespace, "tls:payments.internal.company.com")

			_, err := validator.ValidateCreate(requestContext("alice"), obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("payments.internal.company.com"))
			Expect(recorder.numCalls).To(Equal(1))
		})

		It("Should admit creation when the user can create routes/custom-host", func() {
			recorder := &sarRecorder{allowed: true}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			obj = newWebServer("privileged", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateCreate(requestContext("admin"), obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(recorder.numCalls).To(Equal(1))
		})

		It("Should fail closed when the admission request is missing", func() {
			recorder := &sarRecorder{allowed: true}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			obj = newWebServer("no-request", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateCreate(context.Background(), obj)
			Expect(err).To(HaveOccurred())
			Expect(recorder.numCalls).To(BeZero())
		})

		It("Should fail closed when no API client is configured", func() {
			validator = WebServerCustomValidator{IsOpenShift: true}

			obj = newWebServer("no-client", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateCreate(requestContext("alice"), obj)
			Expect(err).To(HaveOccurred())
		})
	})

	Context("When a WebServer does not ask for a custom route hostname", func() {
		It("Should not consult the authorizer for a generated hostname", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			for _, hostname := range []string{"", "NONE", "tls"} {
				obj = newWebServer("generated-"+hostname, testNamespace, hostname)

				_, err := validator.ValidateCreate(requestContext("alice"), obj)
				Expect(err).NotTo(HaveOccurred(), "hostname %q should not need authorization", hostname)
			}

			Expect(recorder.numCalls).To(BeZero())
		})

		It("Should not consult the authorizer outside OpenShift, where no Route is created", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: false}

			obj = newWebServer("kubernetes-app", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateCreate(requestContext("alice"), obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(recorder.numCalls).To(BeZero())
		})
	})

	Context("When updating a WebServer under Validating Webhook", func() {
		It("Should leave an already authorized hostname alone", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			oldObj = newWebServer("unchanged", testNamespace, "payments.internal.company.com")
			obj = newWebServer("unchanged", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateUpdate(requestContext("alice"), oldObj, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(recorder.numCalls).To(BeZero())
		})

		It("Should deny an unauthorized user changing the hostname", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			oldObj = newWebServer("changed", testNamespace, "mine.example.com")
			obj = newWebServer("changed", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateUpdate(requestContext("alice"), oldObj, obj)
			Expect(err).To(HaveOccurred())
			Expect(recorder.numCalls).To(Equal(1))
		})

		It("Should deny an unauthorized user adding a hostname to a generated one", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			oldObj = newWebServer("promoted", testNamespace, "")
			obj = newWebServer("promoted", testNamespace, "payments.internal.company.com")

			_, err := validator.ValidateUpdate(requestContext("alice"), oldObj, obj)
			Expect(err).To(HaveOccurred())
			Expect(recorder.numCalls).To(Equal(1))
		})

		It("Should admit dropping a custom hostname", func() {
			recorder := &sarRecorder{allowed: false}
			validator = WebServerCustomValidator{Client: recorder.client(), IsOpenShift: true}

			oldObj = newWebServer("demoted", testNamespace, "payments.internal.company.com")
			obj = newWebServer("demoted", testNamespace, "")

			_, err := validator.ValidateUpdate(requestContext("alice"), oldObj, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(recorder.numCalls).To(BeZero())
		})
	})
})
