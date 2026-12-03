package exposure

import (
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"testing"
)

func TestCompletedDiscoveryEmitsPerContainerNegatives(t *testing.T) {
	inv := inventoryWithWorkload("default", "internal", map[string]string{"app": "internal"},
		containerImage("app", "app:v1"),
		model.ContainerImage{Name: "setup", ContainerType: "initContainer", ImageRef: "setup:v1"},
		model.ContainerImage{Name: "sidecar", ContainerType: "initContainer", RestartPolicy: "Always", ImageRef: "sidecar:v1"})
	for _, complete := range []bool{false, true} {
		got := Analyze(inv, Objects{CollectionComplete: complete})
		if !complete {
			if len(got) != 0 {
				t.Fatalf("incomplete analysis synthesized negatives: %#v", got)
			}
			continue
		}
		if len(got) != 3 {
			t.Fatalf("got %d entries, want all three containers", len(got))
		}
		for _, ex := range got {
			if ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "observed" || len(ex.Evidence) == 0 {
				t.Fatalf("missing completed negative evidence: %#v", ex)
			}
		}
	}
	if got := AnalyzeWithOptions(inv, Objects{CollectionComplete: true}, AnalyzeOptions{Declared: true}); len(got) != 0 {
		t.Fatalf("declared topology synthesized runtime negatives: %#v", got)
	}
	inv.Resources[0].DirectNodeAccess = true
	if got := Analyze(inv, Objects{CollectionComplete: true}); len(got) != 0 {
		t.Fatalf("hostNetwork/hostPort workload cannot receive a Service-only negative: %#v", got)
	}
}

func TestCompletedDiscoveryRetainsExistingPositiveRoutes(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{CollectionComplete: true}
	// Reuse the real Service/Ingress analysis through a public service fixture.
	svc := service("default", "web", map[string]string{"app": "web"})
	svc.Spec.Type = "LoadBalancer"
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "8.8.8.8"}}
	objects.Services = append(objects.Services, svc)
	got := Analyze(inv, objects)
	ref := resourceRef("default", "web", "app", "container", "")
	if ex := got[ref]; !ex.InternetAccessible {
		t.Fatalf("positive exposure replaced: %#v", ex)
	}
	objects.Services[0].Status.LoadBalancer.Ingress = nil
	if got := Analyze(inv, objects); len(got) != 0 {
		t.Fatalf("pending LB synthesized negative: %#v", got)
	}
}

func TestCompletedDiscoveryEmitsNegativeForVerifiedInternalRoutes(t *testing.T) {
	ref := resourceRef("default", "web", "app", "container", "")
	internalAWSLB := serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
	})
	internalAWSLB.Spec.Type = corev1.ServiceTypeLoadBalancer
	internalAWSLB.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "internal-abc.us-gov-west-1.elb.amazonaws.com"}}

	cases := []struct {
		name         string
		objects      Objects
		wantBasis    string
		wantProvider string
		wantKind     string
		wantEvidence string
	}{
		{
			name: "GKE internal Gateway",
			objects: Objects{
				Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Unstructured: []unstructured.Unstructured{
					gateway("default", "internal-gw", "gke-l7-rilb"),
					httpRoute("default", "internal-route", "internal-gw", "web-svc"),
				},
			},
			wantBasis:    "observed",
			wantProvider: "gke",
			wantKind:     "HTTPRoute",
			wantEvidence: "GKE Gateway default/internal-gw uses internal class gke-l7-rilb",
		},
		{
			name: "AWS internal Gateway via LoadBalancerConfiguration",
			objects: Objects{
				Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Unstructured: []unstructured.Unstructured{
					gateway("default", "aws-internal-gw", "amazon-vpc-lattice"),
					httpRoute("default", "internal-route", "aws-internal-gw", "web-svc"),
					loadBalancerConfigurationWithTargetRef("default", "aws-internal-lbc", "aws-internal-gw", "internal"),
				},
			},
			wantBasis:    "observed",
			wantProvider: "aws",
			wantKind:     "HTTPRoute",
			wantEvidence: "AWS Gateway default/aws-internal-gw LoadBalancerConfiguration scheme is internal",
		},
		{
			name: "AWS internal Gateway via infrastructure parametersRef",
			objects: Objects{
				Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Unstructured: []unstructured.Unstructured{
					gatewayWithInfrastructureParametersRef("default", "aws-internal-gw", "aws-alb", "internal-lbc"),
					httpRoute("default", "internal-route", "aws-internal-gw", "web-svc"),
					loadBalancerConfiguration("default", "internal-lbc", "internal"),
				},
			},
			wantBasis:    "observed",
			wantProvider: "aws",
			wantKind:     "HTTPRoute",
			wantEvidence: "AWS Gateway default/aws-internal-gw references LoadBalancerConfiguration default/internal-lbc with scheme internal",
		},
		{
			name: "Gateway with notInternetAccessibleGatewayClasses ConfigMap override",
			objects: Objects{
				Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Unstructured: []unstructured.Unstructured{
					gateway("default", "custom-gw", "istio-internal"),
					httpRoute("default", "internal-route", "custom-gw", "web-svc"),
				},
				NotInternetAccessibleGatewayClasses: []string{"istio-internal"},
			},
			wantBasis:    "attested",
			wantProvider: "",
			wantKind:     "HTTPRoute",
			wantEvidence: "Gateway default/custom-gw uses class istio-internal declared not internet-reachable by cluster ConfigMap notInternetAccessibleGatewayClasses",
		},
		{
			name: "GKE internal Ingress",
			objects: Objects{
				Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "internal-ing", "gce-internal", "web-svc", nil)},
			},
			wantBasis:    "observed",
			wantProvider: "gke",
			wantKind:     "Ingress",
			wantEvidence: "GKE Ingress default/internal-ing uses internal class gce-internal",
		},
		{
			name: "AWS ALB internal Ingress via annotation",
			objects: Objects{
				Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "internal-alb", "alb", "web-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme": "internal",
				})},
			},
			wantBasis:    "observed",
			wantProvider: "aws",
			wantKind:     "Ingress",
			wantEvidence: "AWS ALB Ingress default/internal-alb uses internal scheme",
		},
		{
			name: "AWS ALB internal Ingress via IngressClassParams",
			objects: Objects{
				Services:       []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				IngressClasses: []networkingv1.IngressClass{ingressClass("alb", "ingress.k8s.aws/alb", "internal-params")},
				Ingresses:      []networkingv1.Ingress{ingress("default", "params-alb", "alb", "web-svc", nil)},
				Unstructured:   []unstructured.Unstructured{ingressClassParams("internal-params", "internal")},
			},
			wantBasis:    "observed",
			wantProvider: "aws",
			wantKind:     "Ingress",
			wantEvidence: "AWS ALB IngressClassParams internal-params uses internal scheme",
		},
		{
			name: "Ingress with notInternetAccessibleIngressClasses ConfigMap override",
			objects: Objects{
				Services:                            []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Ingresses:                           []networkingv1.Ingress{ingress("default", "internal-ing", "nginx-internal", "web-svc", nil)},
				NotInternetAccessibleIngressClasses: []string{"nginx-internal"},
			},
			wantBasis:    "attested",
			wantProvider: "",
			wantKind:     "Ingress",
			wantEvidence: "Ingress default/internal-ing uses class nginx-internal declared not internet-reachable by cluster ConfigMap notInternetAccessibleIngressClasses",
		},
		{
			name: "Ingress with IngressClass labeled internet-reachable=false",
			objects: Objects{
				Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "internal-ing", "gce", "web-svc", nil)},
				IngressClasses: []networkingv1.IngressClass{
					labeledIngressClass("gce", map[string]string{"vdr.fedramp.io/internet-reachable": "false"}),
				},
			},
			wantBasis:    "attested",
			wantProvider: "custom",
			wantKind:     "Ingress",
			wantEvidence: "IngressClass gce labeled vdr.fedramp.io/internet-reachable=false",
		},
		{
			name: "Internal LoadBalancer Service",
			objects: Objects{
				Services: []corev1.Service{internalAWSLB},
			},
			wantBasis:    "observed",
			wantProvider: "aws",
			wantKind:     "Service/LoadBalancer",
			wantEvidence: "Service default/web-svc is type=LoadBalancer (AWS internal load balancer)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))

			partial := tc.objects
			partial.CollectionComplete = false
			if got := Analyze(inv, partial); len(got) != 0 {
				t.Fatalf("incomplete discovery emitted exposure: %#v", got)
			}

			complete := tc.objects
			complete.CollectionComplete = true
			got := Analyze(inv, complete)
			ex, ok := got[ref]
			if !ok {
				t.Fatalf("Analyze() omitted negative exposure for verified internal route")
			}
			if ex.InternetAccessible {
				t.Fatalf("InternetAccessible = true, want false: %#v", ex)
			}
			if ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != tc.wantBasis {
				t.Fatalf("assessment = (%q, %q), want (assessed, %q): %#v", ex.AssessmentStatus, ex.AssessmentBasis, tc.wantBasis, ex)
			}
			if ex.Provider != tc.wantProvider || ex.RouteKind != tc.wantKind {
				t.Fatalf("provider/kind = (%q, %q), want (%q, %q): %#v", ex.Provider, ex.RouteKind, tc.wantProvider, tc.wantKind, ex)
			}
			requireEvidence(t, ex, tc.wantEvidence)
		})
	}
}

func TestCompletedDiscoveryStaysUnassessedForUnknownOrMixedRoutes(t *testing.T) {
	ref := resourceRef("default", "web", "app", "container", "")
	unprovisionedInternalIng := ingress("default", "unprov-ing", "gce-internal", "web-svc", nil)
	unprovisionedInternalIng.Status.LoadBalancer.Ingress = nil

	t.Run("unclassified Gateway class stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "custom-gw", "istio"),
				httpRoute("default", "custom-route", "custom-gw", "web-svc"),
			},
		})
		if len(got) != 0 {
			t.Fatalf("unclassified Gateway synthesized exposure: %#v", got)
		}
	})

	t.Run("unclassified Ingress class stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Ingresses:          []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		})
		if len(got) != 0 {
			t.Fatalf("unclassified Ingress synthesized exposure: %#v", got)
		}
	})

	t.Run("AWS ALB Ingress without explicit scheme stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Ingresses:          []networkingv1.Ingress{ingress("default", "alb-no-scheme", "alb", "web-svc", nil)},
		})
		if len(got) != 0 {
			t.Fatalf("AWS ALB Ingress without explicit scheme synthesized exposure: %#v", got)
		}
	})

	t.Run("unprovisioned Ingress stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Ingresses:          []networkingv1.Ingress{unprovisionedInternalIng},
		})
		if len(got) != 0 {
			t.Fatalf("unprovisioned Ingress synthesized exposure: %#v", got)
		}
	})

	t.Run("internal Gateway plus unknown Gateway stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "internal-gw", "gke-l7-rilb"),
				gateway("default", "unknown-gw", "istio"),
				httpRoute("default", "internal-route", "internal-gw", "web-svc"),
				httpRoute("default", "unknown-route", "unknown-gw", "web-svc"),
			},
		})
		if len(got) != 0 {
			t.Fatalf("mixed internal and unknown Gateway synthesized exposure: %#v", got)
		}
	})

	t.Run("internal Gateway plus public Gateway stays public", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "internal-gw", "gke-l7-rilb"),
				gateway("default", "public-gw", "gke-l7-global-external-managed"),
				httpRoute("default", "internal-route", "internal-gw", "web-svc"),
				httpRoute("default", "public-route", "public-gw", "web-svc"),
			},
		})
		if ex := got[ref]; !ex.InternetAccessible {
			t.Fatalf("public Gateway must win over internal Gateway: %#v", ex)
		}
	})

	t.Run("internal Gateway plus unlabeled NodePort preserves NodePort advisory", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := service("default", "web-svc", map[string]string{"app": "web"})
		svc.Spec.Type = corev1.ServiceTypeNodePort
		svc.Spec.Ports = []corev1.ServicePort{{Port: 80, NodePort: 30080}}
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{svc},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "internal-gw", "gke-l7-rilb"),
				httpRoute("default", "internal-route", "internal-gw", "web-svc"),
			},
		})
		if ex := got[ref]; ex.RouteKind != "Service/NodePort" || ex.InternetAccessible {
			t.Fatalf("NodePort advisory was overwritten: %#v", ex)
		}
	})

	t.Run("route targeting missing parent Gateway stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				httpRoute("default", "orphan-route", "missing-gw", "web-svc"),
			},
		})
		if len(got) != 0 {
			t.Fatalf("orphan Gateway route synthesized exposure: %#v", got)
		}
	})

	t.Run("internal LoadBalancer Service with ExternalIPs stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
		})
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		svc.Spec.ExternalIPs = []string{"203.0.113.20"}
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "internal-abc.us-gov-west-1.elb.amazonaws.com"}}
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{svc},
		})
		if len(got) != 0 {
			t.Fatalf("internal LB Service with ExternalIPs synthesized exposure: %#v", got)
		}
	})

	t.Run("multiple verified internal routes merge evidence and keep attested basis", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Ingresses:          []networkingv1.Ingress{ingress("default", "internal-ing", "gce-internal", "web-svc", nil)},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "custom-gw", "istio-internal"),
				httpRoute("default", "internal-route", "custom-gw", "web-svc"),
			},
			NotInternetAccessibleGatewayClasses: []string{"istio-internal"},
		})
		ex, ok := got[ref]
		if !ok {
			t.Fatalf("Analyze() omitted merged internal exposure")
		}
		if ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "attested" {
			t.Fatalf("unexpected merged internal exposure: %#v", ex)
		}
		if len(ex.Routes) != 2 {
			t.Fatalf("Routes len = %d, want 2: %#v", len(ex.Routes), ex.Routes)
		}
		requireEvidence(t, ex, "GKE Ingress default/internal-ing uses internal class gce-internal")
		requireEvidence(t, ex, "Gateway default/custom-gw uses class istio-internal declared not internet-reachable by cluster ConfigMap notInternetAccessibleGatewayClasses")
	})
}

func TestCompletedDiscoveryAssessesDirectNodeAccessOnPrivateNodes(t *testing.T) {
	ref := resourceRef("sentinelone", "s1-agent", "s1-agent", "container", "")
	newDirectInv := func() *model.Inventory {
		inv := inventoryWithWorkload("sentinelone", "s1-agent", map[string]string{"app": "s1-agent"}, containerImage("s1-agent", "s1:v1"))
		inv.Resources[0].DirectNodeAccess = true
		return inv
	}

	t.Run("private nodes allow assessed negative for hostNetwork workload", func(t *testing.T) {
		got := Analyze(newDirectInv(), Objects{CollectionComplete: true, NodesPrivate: true})
		ex, ok := got[ref]
		if !ok {
			t.Fatal("Analyze() omitted negative exposure for hostNetwork workload on private nodes")
		}
		if ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "observed" {
			t.Fatalf("unexpected exposure: %#v", ex)
		}
		requireEvidence(t, ex, "Completed cluster-wide Kubernetes exposure discovery: no supported external Ingress, Gateway route, or LoadBalancer Service targets this workload, and no Node reports a NodeExternalIP address.")
	})

	t.Run("non-private or unknown nodes keep hostNetwork workload unassessed", func(t *testing.T) {
		if got := Analyze(newDirectInv(), Objects{CollectionComplete: true, NodesPrivate: false}); len(got) != 0 {
			t.Fatalf("hostNetwork workload without private nodes synthesized exposure: %#v", got)
		}
	})

	t.Run("incomplete discovery keeps hostNetwork workload unassessed even on private nodes", func(t *testing.T) {
		if got := Analyze(newDirectInv(), Objects{CollectionComplete: false, NodesPrivate: true}); len(got) != 0 {
			t.Fatalf("incomplete discovery synthesized exposure on private nodes: %#v", got)
		}
	})

	t.Run("private nodes with verified internal route appends node-private evidence", func(t *testing.T) {
		got := Analyze(newDirectInv(), Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{service("sentinelone", "s1-svc", map[string]string{"app": "s1-agent"})},
			Ingresses:          []networkingv1.Ingress{ingress("sentinelone", "internal-ing", "gce-internal", "s1-svc", nil)},
		})
		ex, ok := got[ref]
		if !ok {
			t.Fatal("Analyze() omitted negative exposure for internal-routed hostNetwork workload on private nodes")
		}
		if ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "observed" {
			t.Fatalf("unexpected exposure: %#v", ex)
		}
		requireEvidence(t, ex, "GKE Ingress sentinelone/internal-ing uses internal class gce-internal")
		requireEvidence(t, ex, "No Node reports a NodeExternalIP address; hostNetwork/hostPort access is not directly internet-reachable.")
	})

	t.Run("private nodes with unresolved route still stays unassessed", func(t *testing.T) {
		got := Analyze(newDirectInv(), Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{service("sentinelone", "s1-svc", map[string]string{"app": "s1-agent"})},
			Ingresses:          []networkingv1.Ingress{ingress("sentinelone", "nginx-ing", "nginx", "s1-svc", nil)},
		})
		if len(got) != 0 {
			t.Fatalf("hostNetwork workload with unresolved route synthesized exposure: %#v", got)
		}
	})

	t.Run("hostNetwork workload on private nodes behind public LB stays public", func(t *testing.T) {
		svc := service("sentinelone", "s1-pub", map[string]string{"app": "s1-agent"})
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
		got := Analyze(newDirectInv(), Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{svc},
		})
		if ex := got[ref]; !ex.InternetAccessible {
			t.Fatalf("public LB must win for hostNetwork workload on private nodes: %#v", ex)
		}
	})
}

func TestReviewFindingsRegressionsAndEdgeCases(t *testing.T) {
	ref := resourceRef("default", "web", "app", "container", "")

	t.Run("C1: AWS ALB IngressClassParams internet-facing overrides annotation internal", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			IngressClasses:     []networkingv1.IngressClass{ingressClass("alb", "ingress.k8s.aws/alb", "internet-facing-params")},
			Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "web-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme": "internal",
			})},
			Unstructured: []unstructured.Unstructured{ingressClassParams("internet-facing-params", "internet-facing")},
		})
		ex := got[ref]
		if !ex.InternetAccessible {
			t.Fatalf("IngressClassParams internet-facing must override annotation internal; got %#v", ex)
		}
		requireEvidence(t, ex, "AWS ALB IngressClassParams internet-facing-params uses internet-facing scheme")
	})

	t.Run("H1: NotInternetAccessibleServices does not stamp assessed on incomplete discovery or mixed unresolved routes", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := service("default", "web-svc", map[string]string{"app": "web"})
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}

		// Incomplete collection: must suppress LB without stamping AssessmentStatus="assessed".
		partial := Analyze(inv, Objects{
			CollectionComplete:            false,
			Services:                      []corev1.Service{svc},
			NotInternetAccessibleServices: []string{"default/web-svc"},
		})
		if ex := partial[ref]; ex.InternetAccessible || ex.AssessmentStatus == "assessed" {
			t.Fatalf("incomplete discovery must not stamp assessed negative: %#v", ex)
		}

		// Complete collection, clean single Service: stamped assessed/attested.
		complete := Analyze(inv, Objects{
			CollectionComplete:            true,
			Services:                      []corev1.Service{svc},
			NotInternetAccessibleServices: []string{"default/web-svc"},
		})
		if ex := complete[ref]; ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "attested" {
			t.Fatalf("complete discovery should stamp assessed/attested: %#v", ex)
		}

		// Complete collection, mixed with unresolved nginx Ingress on a second Service: must NOT be assessed.
		secondSvc := service("default", "web-other", map[string]string{"app": "web"})
		mixed := Analyze(inv, Objects{
			CollectionComplete:            true,
			Services:                      []corev1.Service{svc, secondSvc},
			Ingresses:                     []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-other", nil)},
			NotInternetAccessibleServices: []string{"default/web-svc"},
		})
		if ex := mixed[ref]; ex.AssessmentStatus == "assessed" {
			t.Fatalf("mixed unresolved route must not be stamped assessed: %#v", ex)
		}

		// Complete collection, Service also has ExternalIPs: must NOT be assessed.
		extSvc := svc.DeepCopy()
		extSvc.Spec.ExternalIPs = []string{"203.0.113.99"}
		withExtIP := Analyze(inv, Objects{
			CollectionComplete:            true,
			Services:                      []corev1.Service{*extSvc},
			NotInternetAccessibleServices: []string{"default/web-svc"},
		})
		if ex := withExtIP[ref]; ex.AssessmentStatus == "assessed" {
			t.Fatalf("ExternalIPs Service must not be stamped assessed: %#v", ex)
		}
	})

	t.Run("H2: internal LB annotation with public status address stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		// AWS internal annotation ignored by in-tree controller -> public ELB hostname.
		pubHostSvc := serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
		})
		pubHostSvc.Spec.Type = corev1.ServiceTypeLoadBalancer
		pubHostSvc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "a123456.us-gov-west-1.elb.amazonaws.com"}}
		if got := Analyze(inv, Objects{CollectionComplete: true, Services: []corev1.Service{pubHostSvc}}); len(got) != 0 {
			t.Fatalf("internal annotation with non-internal ELB hostname synthesized negative: %#v", got)
		}

		// GKE/third-party internal annotation with public IP.
		pubIPSvc := serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"networking.gke.io/load-balancer-type": "Internal",
		})
		pubIPSvc.Spec.Type = corev1.ServiceTypeLoadBalancer
		pubIPSvc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "34.1.2.3"}}
		if got := Analyze(inv, Objects{CollectionComplete: true, Services: []corev1.Service{pubIPSvc}}); len(got) != 0 {
			t.Fatalf("internal annotation with public IP synthesized negative: %#v", got)
		}
	})

	t.Run("H3: AWS LoadBalancerConfiguration name-match guess or unbound internet-facing config stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		// Name-match guess without targetRef or parametersRef must NOT emit internal negative.
		gotNameGuess := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "aws-gw", "aws-alb"),
				httpRoute("default", "route", "aws-gw", "web-svc"),
				loadBalancerConfiguration("default", "aws-gw", "internal"),
			},
		})
		if len(gotNameGuess) != 0 {
			t.Fatalf("unreferenced LoadBalancerConfiguration name match synthesized negative: %#v", gotNameGuess)
		}

		// Explicit internal parametersRef alongside an unbound internet-facing LBC (possible GatewayClass config) stays unassessed.
		gotWithClassConfig := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "internal-lbc"),
				httpRoute("default", "route", "aws-gw", "web-svc"),
				loadBalancerConfiguration("default", "internal-lbc", "internal"),
				loadBalancerConfiguration("default", "class-level-public-lbc", "internet-facing"),
			},
		})
		if len(gotWithClassConfig) != 0 {
			t.Fatalf("internal LBC with unbound internet-facing LBC synthesized negative: %#v", gotWithClassConfig)
		}
	})

	t.Run("M1: cross-namespace Gateway backend without ReferenceGrant stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("backend", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("backend", "api-svc", map[string]string{"app": "api"})},
			Unstructured: []unstructured.Unstructured{
				gateway("frontend", "public-gw", "gke-l7-global-external-managed"),
				routeWithBackendRef("HTTPRoute", "frontend", "cross-ns-route", "public-gw", map[string]any{"name": "api-svc", "namespace": "backend", "port": int64(80)}),
			},
		})
		if len(got) != 0 {
			t.Fatalf("cross-namespace backend without ReferenceGrant synthesized negative: %#v", got)
		}
	})

	t.Run("M3: routeParentRefs ignores non-Gateway parent kind and marks backend unresolved", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		meshRoute := unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata":   map[string]any{"namespace": "default", "name": "mesh-route"},
			"spec": map[string]any{
				"parentRefs": []any{map[string]any{"group": "", "kind": "Service", "name": "internal-gw"}},
				"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "web-svc", "port": int64(80)}}}},
			},
		}}
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "internal-gw", "gke-l7-rilb"),
				meshRoute,
			},
		})
		if len(got) != 0 {
			t.Fatalf("non-Gateway parentRef matched internal Gateway: %#v", got)
		}
	})

	t.Run("GKE standalone NEG exposed_ports Service stays unassessed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		negSvc := serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/neg": `{"exposed_ports": {"80": {"name": "web-neg"}}}`,
		})
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{negSvc},
		})
		if len(got) != 0 {
			t.Fatalf("standalone NEG exposed_ports Service synthesized negative: %#v", got)
		}
	})

	t.Run("L2: internal route preserves initContainer restartPolicy evidence", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"},
			containerImage("app", "web:v1"),
			model.ContainerImage{Name: "init", ContainerType: "initContainer", ImageRef: "init:v1"},
		)
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			Services:           []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
			Ingresses:          []networkingv1.Ingress{ingress("default", "internal-ing", "gce-internal", "web-svc", nil)},
		})
		initRef := resourceRef("default", "web", "init", "initContainer", "")
		ex, ok := got[initRef]
		if !ok {
			t.Fatal("missing internal exposure for initContainer")
		}
		requireEvidence(t, ex, "init container default/web/init is not internet accessible because restartPolicy is not Always")
	})
}

func loadBalancerConfigurationWithTargetRef(namespace, name, gatewayName, scheme string) unstructured.Unstructured {
	obj := loadBalancerConfiguration(namespace, name, scheme)
	obj.Object["spec"].(map[string]any)["targetRef"] = map[string]any{
		"group": "gateway.networking.k8s.io",
		"kind":  "Gateway",
		"name":  gatewayName,
	}
	return obj
}
