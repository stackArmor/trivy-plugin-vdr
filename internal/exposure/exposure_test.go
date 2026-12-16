package exposure

import (
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestAnalyzeGKEGatewayPublicAndInternalClasses(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-global-external-managed"),
			httpRoute("default", "public-route", "public-gw", "web-svc"),
			gateway("default", "internal-gw", "gke-l7-rilb"),
			httpRoute("default", "internal-route", "internal-gw", "web-svc"),
		},
	}

	got := Analyze(inv, objects)

	ref := resourceRef("default", "web", "app", "container", "")
	exposure := got[ref]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "gke" || exposure.RouteKind != "HTTPRoute" || exposure.RouteName != "public-route" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "GKE Gateway default/public-gw uses public class gke-l7-global-external-managed")
}

func TestAnalyzeGatewayRouteIncludesReachabilityMetadata(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	route := routeWithBackendRef("HTTPRoute", "default", "public-route", "public-gw", map[string]any{"name": "web-svc", "port": int64(80)})
	route.Object["spec"].(map[string]any)["hostnames"] = []any{"api.example.com"}
	route.Object["spec"].(map[string]any)["rules"] = []any{map[string]any{
		"matches": []any{map[string]any{
			"path":    map[string]any{"type": "PathPrefix", "value": "/api"},
			"headers": []any{map[string]any{"type": "Exact", "name": "x-tenant", "value": "fedramp"}},
		}},
		"filters": []any{map[string]any{
			"type": "URLRewrite",
			"urlRewrite": map[string]any{
				"path": map[string]any{"type": "ReplacePrefixMatch", "replacePrefixMatch": "/"},
			},
		}},
		"backendRefs": []any{map[string]any{"name": "web-svc", "port": int64(80)}},
	}}
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-global-external-managed"),
			route,
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if len(exposure.Routes) != 1 {
		t.Fatalf("Routes = %#v, want one route metadata entry", exposure.Routes)
	}
	metadata := exposure.Routes[0]
	if metadata.Hostnames[0] != "api.example.com" || metadata.Paths[0].Value != "/api" {
		t.Fatalf("route metadata = %#v, want hostname and /api path", metadata)
	}
	if metadata.Headers[0].Name != "x-tenant" || metadata.Headers[0].Value != "fedramp" {
		t.Fatalf("headers = %#v, want x-tenant=fedramp", metadata.Headers)
	}
	if metadata.Rewrites[0].PathReplacePrefixMatch != "/" {
		t.Fatalf("rewrites = %#v, want ReplacePrefixMatch /", metadata.Rewrites)
	}
}

func TestAnalyzeGKEGatewayInternalClassIsNotPublic(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "internal-gw", "gke-l7-rilb"),
			httpRoute("default", "internal-route", "internal-gw", "web-svc"),
		},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure for internal GKE Gateway", got)
	}
}

func TestAnalyzeGKEGatewayIAPBackendPolicyProtectsTargetService(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-global-external-managed"),
			httpRoute("default", "public-route", "public-gw", "web-svc"),
			gcpBackendPolicyIAP("default", "web-iap", "web-svc", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Type != "iap" || exposure.Protection.Provider != "gke" || !exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want enabled GKE IAP", exposure.Protection)
	}
	requireEvidence(t, exposure, "GKE GCPBackendPolicy default/web-iap enables IAP for Service default/web-svc")
}

func TestAnalyzeGKEGatewayBackendPolicyCloudArmorIsVisibleWithoutChangingReachability(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-global-external-managed"),
			httpRoute("default", "public-route", "public-gw", "web-svc"),
			gcpBackendPolicyCloudArmor("default", "web-armor", "web-svc", "prod-armor"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want public with Cloud Armor visibility only: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.SecurityPolicy == nil {
		t.Fatalf("Protection = %#v, want Cloud Armor security policy visibility", exposure.Protection)
	}
	if exposure.Protection.SecurityPolicy.Type != "cloud-armor" || exposure.Protection.SecurityPolicy.Name != "prod-armor" {
		t.Fatalf("SecurityPolicy = %#v, want Cloud Armor prod-armor", exposure.Protection.SecurityPolicy)
	}
	requireEvidence(t, exposure, "GKE GCPBackendPolicy default/web-armor attaches Cloud Armor policy prod-armor to Service default/web-svc")
}

func TestAnalyzeGKEIngressGCEAndInternalClasses(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{
			ingress("default", "public-ing", "gce", "web-svc", nil),
			ingress("default", "internal-ing", "gce-internal", "web-svc", nil),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "gke" || exposure.RouteKind != "Ingress" || exposure.RouteName != "public-ing" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "GKE Ingress default/public-ing uses public class gce")
}

func TestAnalyzeGKEIngressIncludesAppProtocolMetadata(t *testing.T) {
	appProtocol := "kubernetes.io/h2c"
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/app-protocols": `{"public":"HTTP2"}`,
		}, corev1.ServicePort{Name: "public", Port: 80, TargetPort: intstrFromInt(8080), Protocol: corev1.ProtocolTCP, AppProtocol: &appProtocol})},
		Ingresses: []networkingv1.Ingress{ingressWithServicePortName("default", "public-ing", "gce", "web-svc", "public", nil)},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if len(exposure.Routes) != 1 {
		t.Fatalf("Routes = %#v, want one route metadata entry", exposure.Routes)
	}
	metadata := exposure.Routes[0]
	if metadata.BackendProtocol != "HTTPS" || metadata.BackendProtocolVersion != "HTTP2" || !metadata.BackendTLS {
		t.Fatalf("protocol metadata = %#v, want HTTPS backend with HTTP2 version and BackendTLS", metadata)
	}
	if len(metadata.ALPN) != 1 || metadata.ALPN[0] != "h2" {
		t.Fatalf("ALPN = %#v, want h2", metadata.ALPN)
	}
	if metadata.BackendServicePortName != "public" || metadata.BackendServicePort != 80 || metadata.BackendTargetPort != "8080" {
		t.Fatalf("service port metadata = %#v, want public/80 target 8080", metadata)
	}
	if metadata.BackendServicePortProtocol != "TCP" || metadata.BackendAppProtocol != "kubernetes.io/h2c" {
		t.Fatalf("service protocol metadata = %#v, want TCP appProtocol kubernetes.io/h2c", metadata)
	}
}

func TestAnalyzeGKEIngressDefaultsToHTTP1AndFailsClosedOnInvalidAnnotation(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	got := Analyze(inv, Objects{
		Services:  []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, nil, servicePort("http", 80))},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	metadata := got[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if metadata.BackendProtocol != "HTTP" || metadata.BackendProtocolVersion != "HTTP1" || metadata.BackendTLS {
		t.Fatalf("default GKE Ingress protocol = %#v, want HTTP/HTTP1 without backend TLS", metadata)
	}
	if len(metadata.ALPN) != 1 || metadata.ALPN[0] != "http/1.1" {
		t.Fatalf("default GKE Ingress ALPN = %#v, want [http/1.1]", metadata.ALPN)
	}

	broken := Analyze(inv, Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/app-protocols": `{not-json`,
		}, servicePort("http", 80))},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	brokenRoute := broken[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if brokenRoute.BackendProtocol != "" || brokenRoute.BackendProtocolVersion != "" || len(brokenRoute.ALPN) != 0 {
		t.Fatalf("malformed app-protocols annotation = %#v, want empty fail-closed protocol", brokenRoute)
	}

	unmatchedPort := Analyze(inv, Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	unmatchedRoute := unmatchedPort[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if unmatchedRoute.BackendProtocol != "" || unmatchedRoute.BackendProtocolVersion != "" || len(unmatchedRoute.ALPN) != 0 {
		t.Fatalf("unmatched Service port = %#v, want empty fail-closed protocol", unmatchedRoute)
	}

	// Unnamed Service port with {"":"HTTP2"} must not fall back to HTTP/1.1.
	unnamed := Analyze(inv, Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/app-protocols": `{"":"HTTP2"}`,
		}, corev1.ServicePort{Port: 80, TargetPort: intstrFromInt(8443), Protocol: corev1.ProtocolTCP})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	unnamedRoute := unnamed[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if unnamedRoute.BackendProtocol != "HTTPS" || unnamedRoute.BackendProtocolVersion != "HTTP2" || !unnamedRoute.BackendTLS {
		t.Fatalf("unnamed port HTTP2 annotation = %#v, want HTTPS/HTTP2 with BackendTLS", unnamedRoute)
	}

	// Legacy service.alpha.kubernetes.io/app-protocols takes precedence over cloud.google.com/app-protocols.
	legacy := Analyze(inv, Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"service.alpha.kubernetes.io/app-protocols": `{"http":"HTTP2"}`,
			"cloud.google.com/app-protocols":            `{"http":"HTTP"}`,
		}, servicePort("http", 80))},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	legacyRoute := legacy[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if legacyRoute.BackendProtocol != "HTTPS" || legacyRoute.BackendProtocolVersion != "HTTP2" || !legacyRoute.BackendTLS {
		t.Fatalf("legacy app-protocols precedence = %#v, want HTTPS/HTTP2", legacyRoute)
	}

	// JSON null value fails closed instead of defaulting to HTTP/1.1.
	nullMap := Analyze(inv, Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/app-protocols": `null`,
		}, servicePort("http", 80))},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	})
	nullRoute := nullMap[resourceRef("default", "web", "app", "container", "")].Routes[0]
	if nullRoute.BackendProtocol != "" || nullRoute.BackendProtocolVersion != "" {
		t.Fatalf("JSON null app-protocols = %#v, want empty fail-closed protocol", nullRoute)
	}

	// Non-GKE controller owning class named gce must not be misclassified as GKE.
	hijacked := Analyze(inv, Objects{
		Services:  []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, nil, servicePort("http", 80))},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		IngressClasses: []networkingv1.IngressClass{{
			ObjectMeta: metav1.ObjectMeta{Name: "gce"},
			Spec:       networkingv1.IngressClassSpec{Controller: "traefik.io/ingress-controller"},
		}},
	})
	if len(hijacked) != 0 {
		t.Fatalf("non-GKE controller on class gce produced exposure %#v, want unresolved/empty", hijacked)
	}
}

func TestAnalyzeGKEGatewayProtocolResolution(t *testing.T) {
	cases := []struct {
		name        string
		routeKind   string
		appProtocol string
		wantProto   string
		wantVersion string
		wantTLS     bool
		wantALPN    string
	}{
		{
			name:        "HTTPRoute defaults to HTTP/1.1 when appProtocol omitted",
			routeKind:   "HTTPRoute",
			wantProto:   "HTTP",
			wantVersion: "HTTP1",
			wantALPN:    "http/1.1",
		},
		{
			name:        "HTTPRoute HTTPS appProtocol enables backend TLS HTTP/1.1",
			routeKind:   "HTTPRoute",
			appProtocol: "HTTPS",
			wantProto:   "HTTPS",
			wantVersion: "HTTP1",
			wantTLS:     true,
			wantALPN:    "http/1.1",
		},
		{
			name:        "HTTPRoute HTTP2 appProtocol marks TLS HTTP/2",
			routeKind:   "HTTPRoute",
			appProtocol: "HTTP2",
			wantProto:   "HTTPS",
			wantVersion: "HTTP2",
			wantTLS:     true,
			wantALPN:    "h2",
		},
		{
			name:        "HTTPRoute kubernetes.io/h2c marks cleartext HTTP/2",
			routeKind:   "HTTPRoute",
			appProtocol: "kubernetes.io/h2c",
			wantProto:   "HTTP",
			wantVersion: "HTTP2",
			wantALPN:    "h2",
		},
		{
			name:        "HTTPRoute unknown appProtocol fails closed",
			routeKind:   "HTTPRoute",
			appProtocol: "custom-proto",
		},
		{
			name:        "GRPCRoute keeps GRPC without asserting transport when appProtocol omitted",
			routeKind:   "GRPCRoute",
			wantProto:   "",
			wantVersion: "GRPC",
			wantALPN:    "h2",
		},
		{
			name:        "GRPCRoute kubernetes.io/h2c marks cleartext HTTP GRPC",
			routeKind:   "GRPCRoute",
			appProtocol: "kubernetes.io/h2c",
			wantProto:   "HTTP",
			wantVersion: "GRPC",
			wantALPN:    "h2",
		},
		{
			name:        "GRPCRoute HTTPS appProtocol enables backend TLS GRPC",
			routeKind:   "GRPCRoute",
			appProtocol: "HTTPS",
			wantProto:   "HTTPS",
			wantVersion: "GRPC",
			wantTLS:     true,
			wantALPN:    "h2",
		},
	}

	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := corev1.ServicePort{Name: "web", Port: 80, TargetPort: intstrFromInt(8080), Protocol: corev1.ProtocolTCP}
			if tc.appProtocol != "" {
				ap := tc.appProtocol
				port.AppProtocol = &ap
			}
			got := Analyze(inv, Objects{
				Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, nil, port)},
				Unstructured: []unstructured.Unstructured{
					gateway("default", "public-gw", "gke-l7-regional-external-managed"),
					route(tc.routeKind, "default", "public-route", "public-gw", "web-svc"),
				},
			})
			metadata := got[resourceRef("default", "web", "app", "container", "")].Routes[0]
			if metadata.BackendProtocol != tc.wantProto || metadata.BackendProtocolVersion != tc.wantVersion || metadata.BackendTLS != tc.wantTLS {
				t.Fatalf("metadata = %#v, want proto=%q version=%q tls=%v", metadata, tc.wantProto, tc.wantVersion, tc.wantTLS)
			}
			if tc.wantALPN == "" {
				if len(metadata.ALPN) != 0 {
					t.Fatalf("ALPN = %#v, want empty", metadata.ALPN)
				}
			} else if len(metadata.ALPN) != 1 || metadata.ALPN[0] != tc.wantALPN {
				t.Fatalf("ALPN = %#v, want [%s]", metadata.ALPN, tc.wantALPN)
			}
		})
	}
}

func TestAnalyzeNginxIngressProtocolAndSSLPassthrough(t *testing.T) {
	cases := []struct {
		name            string
		className       string
		controller      string
		annotations     map[string]string
		wantProto       string
		wantVersion     string
		wantTLS         bool
		wantPassthrough bool
		wantALPN        string
	}{
		{
			name:        "nginx class declared via ConfigMap defaults to HTTP/1.1",
			className:   "nginx",
			wantProto:   "HTTP",
			wantVersion: "HTTP1",
			wantALPN:    "http/1.1",
		},
		{
			name:        "custom class backed by k8s.io/ingress-nginx controller defaults to HTTP/1.1",
			className:   "public-edge",
			controller:  "k8s.io/ingress-nginx",
			wantProto:   "HTTP",
			wantVersion: "HTTP1",
			wantALPN:    "http/1.1",
		},
		{
			name:        "HTTPS backend-protocol sets backendTls HTTP/1.1",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/backend-protocol": "HTTPS"},
			wantProto:   "HTTPS",
			wantVersion: "HTTP1",
			wantTLS:     true,
			wantALPN:    "http/1.1",
		},
		{
			name:        "GRPC backend-protocol marks GRPC h2",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/backend-protocol": "GRPC"},
			wantProto:   "GRPC",
			wantVersion: "GRPC",
			wantALPN:    "h2",
		},
		{
			name:        "GRPCS backend-protocol marks HTTPS GRPC h2",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/backend-protocol": "GRPCS"},
			wantProto:   "HTTPS",
			wantVersion: "GRPC",
			wantTLS:     true,
			wantALPN:    "h2",
		},
		{
			name:            "ssl-passthrough sets tlsPassthrough and clears backend protocol",
			className:       "nginx",
			annotations:     map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "true", "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS"},
			wantPassthrough: true,
		},
		{
			name:            "ssl-passthrough numeric 1 parses true via strconv.ParseBool",
			className:       "nginx",
			annotations:     map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "1"},
			wantPassthrough: true,
		},
		{
			name:            "ssl-passthrough single-letter T parses true via strconv.ParseBool",
			className:       "nginx",
			annotations:     map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "T"},
			wantPassthrough: true,
		},
		{
			name:        "ssl-passthrough malformed value fails closed",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "yes"},
		},
		{
			name:        "canary Ingress fails closed instead of defaulting to HTTP/1.1",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/canary": "true"},
		},
		{
			name:      "configuration-snippet fails closed instead of asserting HTTP/1.1",
			className: "nginx",
			annotations: map[string]string{
				"nginx.ingress.kubernetes.io/backend-protocol":      "HTTPS",
				"nginx.ingress.kubernetes.io/configuration-snippet": "grpc_pass grpcs://backend;",
			},
		},
		{
			name:      "server-snippet fails closed instead of asserting HTTP/1.1",
			className: "nginx",
			annotations: map[string]string{
				"nginx.ingress.kubernetes.io/server-snippet": "http2 on;",
			},
		},
		{
			name:      "stream-snippet fails closed instead of asserting HTTP/1.1",
			className: "nginx",
			annotations: map[string]string{
				"nginx.ingress.kubernetes.io/stream-snippet": "proxy_pass backend;",
			},
		},
		{
			name:      "whitespace-only configuration-snippet preserves HTTP/1.1 resolution",
			className: "nginx",
			annotations: map[string]string{
				"nginx.ingress.kubernetes.io/backend-protocol":      "HTTPS",
				"nginx.ingress.kubernetes.io/configuration-snippet": "   \n\t  ",
			},
			wantProto:   "HTTPS",
			wantVersion: "HTTP1",
			wantTLS:     true,
			wantALPN:    "http/1.1",
		},
		{
			name:        "proxy-http-version 1.0 preserves HTTP1 without asserting http/1.1 ALPN",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/backend-protocol": "HTTPS", "nginx.ingress.kubernetes.io/proxy-http-version": "1.0"},
			wantProto:   "HTTPS",
			wantVersion: "HTTP1",
			wantTLS:     true,
		},
		{
			name:        "non-HTTP backend-protocol like FCGI leaves version empty to fail closed",
			className:   "nginx",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/backend-protocol": "FCGI"},
			wantProto:   "FCGI",
		},
		{
			name:       "F5 nginx.org controller does not assume k8s.io/ingress-nginx defaults",
			className:  "nginx",
			controller: "nginx.org/ingress-controller",
		},
		{
			name:       "unrelated custom IngressClass fails closed",
			className:  "traefik",
			controller: "traefik.io/ingress-controller",
		},
		{
			name:        "stale nginx annotation on explicit non-nginx class without IngressClass object fails closed",
			className:   "traefik",
			annotations: map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "false"},
		},
	}

	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			objects := Objects{
				Services:                         []corev1.Service{serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, nil, servicePort("http", 80))},
				Ingresses:                        []networkingv1.Ingress{ingress("default", "public-ing", tc.className, "web-svc", tc.annotations)},
				InternetAccessibleIngressClasses: []string{tc.className},
			}
			if tc.controller != "" {
				objects.IngressClasses = []networkingv1.IngressClass{{
					ObjectMeta: metav1.ObjectMeta{Name: tc.className},
					Spec:       networkingv1.IngressClassSpec{Controller: tc.controller},
				}}
			}
			got := Analyze(inv, objects)
			metadata := got[resourceRef("default", "web", "app", "container", "")].Routes[0]
			if metadata.BackendProtocol != tc.wantProto ||
				metadata.BackendProtocolVersion != tc.wantVersion ||
				metadata.BackendTLS != tc.wantTLS ||
				metadata.TLSPassthrough != tc.wantPassthrough {
				t.Fatalf("metadata = %#v, want proto=%q version=%q tls=%v passthrough=%v", metadata, tc.wantProto, tc.wantVersion, tc.wantTLS, tc.wantPassthrough)
			}
			if tc.wantALPN == "" {
				if len(metadata.ALPN) != 0 {
					t.Fatalf("ALPN = %#v, want empty", metadata.ALPN)
				}
			} else if len(metadata.ALPN) != 1 || metadata.ALPN[0] != tc.wantALPN {
				t.Fatalf("ALPN = %#v, want [%s]", metadata.ALPN, tc.wantALPN)
			}
		})
	}
}

func TestAnalyzeMergesMultiplePublicRoutesRegardlessOfOrder(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	h2 := "HTTP2"
	svc := serviceWithPortsAndAnnotations(
		"default", "web-svc", map[string]string{"app": "web"}, nil,
		corev1.ServicePort{Name: "http", Port: 80, TargetPort: intstrFromInt(8080), Protocol: corev1.ProtocolTCP},
		corev1.ServicePort{Name: "h2", Port: 443, TargetPort: intstrFromInt(8443), Protocol: corev1.ProtocolTCP, AppProtocol: &h2},
	)
	ing1 := ingress("default", "http1-ing", "nginx", "web-svc", nil)
	ing2 := ingress("default", "passthrough-ing", "nginx", "web-svc", map[string]string{"nginx.ingress.kubernetes.io/ssl-passthrough": "true"})
	gw := gateway("default", "public-gw", "gke-l7-regional-external-managed")
	gwRoute := routeWithBackendRef("HTTPRoute", "default", "h2-route", "public-gw", map[string]any{"name": "web-svc", "port": int64(443)})

	for _, order := range [][]networkingv1.Ingress{{ing1, ing2}, {ing2, ing1}} {
		got := Analyze(inv, Objects{
			Services:                         []corev1.Service{svc},
			Ingresses:                        order,
			InternetAccessibleIngressClasses: []string{"nginx"},
			Unstructured:                     []unstructured.Unstructured{gw, gwRoute},
		})
		exposure := got[resourceRef("default", "web", "app", "container", "")]
		if len(exposure.Routes) != 3 {
			t.Fatalf("len(Routes) = %d (%#v), want all 3 public routes preserved", len(exposure.Routes), exposure.Routes)
		}
		var sawHTTP1, sawHTTP2, sawPassthrough bool
		for _, r := range exposure.Routes {
			if r.BackendProtocolVersion == "HTTP1" {
				sawHTTP1 = true
			}
			if r.BackendProtocolVersion == "HTTP2" {
				sawHTTP2 = true
			}
			if r.TLSPassthrough {
				sawPassthrough = true
			}
		}
		if !sawHTTP1 || !sawHTTP2 || !sawPassthrough {
			t.Fatalf("merged routes missing protocol diversity: http1=%v http2=%v passthrough=%v routes=%#v", sawHTTP1, sawHTTP2, sawPassthrough, exposure.Routes)
		}
	}
}

func TestAnalyzeGKEGatewayBackendTLSPolicyAndZeroWeightBackend(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	svc := serviceWithPortsAndAnnotations(
		"default", "web-svc", map[string]string{"app": "web"}, nil,
		corev1.ServicePort{Name: "tls-port", Port: 8443, TargetPort: intstrFromInt(8443), Protocol: corev1.ProtocolTCP},
		corev1.ServicePort{Name: "plain-port", Port: 80, TargetPort: intstrFromInt(8080), Protocol: corev1.ProtocolTCP},
	)
	tlsPolicy := unstructuredWithGroup("gateway.networking.k8s.io/v1alpha3", "BackendTLSPolicy", "default", "web-tls", map[string]any{
		"targetRefs": []any{map[string]any{"group": "", "kind": "Service", "name": "web-svc", "sectionName": "tls-port"}},
	})
	// Route has tls-port weight 100 and plain-port weight 0 (must ignore weight 0).
	gwRoute := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   map[string]any{"namespace": "default", "name": "weighted-route"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "public-gw"}},
			"rules": []any{map[string]any{
				"backendRefs": []any{
					map[string]any{"name": "web-svc", "port": int64(8443), "weight": int64(100)},
					map[string]any{"name": "web-svc", "port": int64(80), "weight": int64(0)},
				},
			}},
		},
	}}
	got := Analyze(inv, Objects{
		Services: []corev1.Service{svc},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-regional-external-managed"),
			gwRoute,
			tlsPolicy,
		},
	})
	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if len(exposure.Routes) != 1 {
		t.Fatalf("Routes = %#v, want only non-zero-weight port 8443", exposure.Routes)
	}
	r := exposure.Routes[0]
	if r.BackendServicePort != 8443 || r.BackendProtocol != "HTTPS" || !r.BackendTLS || r.BackendProtocolVersion != "HTTP1" {
		t.Fatalf("BackendTLSPolicy route = %#v, want HTTPS/HTTP1 with BackendTLS on port 8443", r)
	}
}

func TestAnalyzeGKEIngressInternalClassIsNotPublic(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "internal-ing", "gce-internal", "web-svc", nil)},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure for internal GKE Ingress", got)
	}
}

func TestAnalyzeGKEIngressBackendConfigIAPProtectsTargetService(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/backend-config": `{"default":"web-backend"}`,
		})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "web-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Type != "iap" || exposure.Protection.Provider != "gke" || !exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want enabled GKE IAP", exposure.Protection)
	}
	requireEvidence(t, exposure, "GKE BackendConfig default/web-backend enables IAP for Service default/web-svc")
}

func TestAnalyzeGKEIngressBackendConfigPortsOnlyProtectMatchingServicePort(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{
			serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
				"cloud.google.com/backend-config": `{"ports":{"admin":"admin-backend"}}`,
			}, servicePort("public", 80), servicePort("admin", 8080)),
		},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "admin-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true because Ingress targets unprotected service port: %#v", exposure)
	}
	if exposure.Protection != nil {
		t.Fatalf("Protection = %#v, want nil for unprotected service port", exposure.Protection)
	}
}

func TestAnalyzeGKEIngressBackendConfigPortOverrideIgnoresProtectedDefault(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{
			serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
				"cloud.google.com/backend-config": `{"default":"protected-backend","ports":{"public":"public-backend"}}`,
			}, servicePort("public", 80)),
		},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "protected-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true because explicit service port BackendConfig overrides protected default: %#v", exposure)
	}
	if exposure.Protection != nil {
		t.Fatalf("Protection = %#v, want nil because protected default does not apply to explicit service port", exposure.Protection)
	}
}

func TestAnalyzeGKEIngressBetaBackendConfigAnnotationProtectsTargetService(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"beta.cloud.google.com/backend-config": `{"default":"web-backend"}`,
		})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "web-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false because beta BackendConfig annotation enables IAP: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Type != "iap" || exposure.Protection.Provider != "gke" || !exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want enabled GKE IAP", exposure.Protection)
	}
}

func TestAnalyzeGKEIngressBackendConfigPortNameAnnotationMatchesIngressPortNumber(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{
			serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
				"cloud.google.com/backend-config": `{"ports":{"public":"web-backend"}}`,
			}, servicePort("public", 80)),
		},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "web-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false because BackendConfig targets the service port by name: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Type != "iap" || exposure.Protection.Provider != "gke" || !exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want enabled GKE IAP", exposure.Protection)
	}
}

func TestAnalyzeGKEIngressBackendConfigPortNumberAnnotationMatchesIngressPortName(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{
			serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
				"cloud.google.com/backend-config": `{"ports":{"80":"web-backend"}}`,
			}, servicePort("public", 80)),
		},
		Ingresses: []networkingv1.Ingress{ingressWithServicePortName("default", "public-ing", "gce", "web-svc", "public", nil)},
		Unstructured: []unstructured.Unstructured{
			backendConfigIAP("default", "web-backend", true),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false because BackendConfig targets the service port by number: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Type != "iap" || exposure.Protection.Provider != "gke" || !exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want enabled GKE IAP", exposure.Protection)
	}
}

func TestAnalyzeAWSALBIngressSchemeAndClassParams(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		IngressClasses: []networkingv1.IngressClass{
			ingressClass("alb", "ingress.k8s.aws/alb", "internet-facing-params"),
		},
		Ingresses: []networkingv1.Ingress{
			ingress("default", "annotation-alb", "alb", "api-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme": "internet-facing",
			}),
			ingress("default", "params-alb", "alb", "api-svc", nil),
		},
		Unstructured: []unstructured.Unstructured{
			ingressClassParams("internet-facing-params", "internet-facing"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "aws" || exposure.RouteKind != "Ingress" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "AWS ALB Ingress default/annotation-alb uses internet-facing scheme")
}

func TestAnalyzeAWSALBIngressClassParamsInternetFacing(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		IngressClasses: []networkingv1.IngressClass{
			ingressClass("alb", "ingress.k8s.aws/alb", "internet-facing-params"),
		},
		Ingresses: []networkingv1.Ingress{ingress("default", "params-alb", "alb", "api-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			ingressClassParams("internet-facing-params", "internet-facing"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "aws" || exposure.RouteKind != "Ingress" || exposure.RouteName != "params-alb" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "AWS ALB IngressClassParams internet-facing-params uses internet-facing scheme")
}

func TestAnalyzeAWSALBIngressIncludesProtocolMetadata(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "grpc-alb", "", "api-svc", map[string]string{
			"kubernetes.io/ingress.class":                        "alb",
			"alb.ingress.kubernetes.io/scheme":                   "internet-facing",
			"alb.ingress.kubernetes.io/listen-ports":             `[{"HTTPS":443}]`,
			"alb.ingress.kubernetes.io/backend-protocol":         "HTTPS",
			"alb.ingress.kubernetes.io/backend-protocol-version": "GRPC",
		})},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if len(exposure.Routes) != 1 {
		t.Fatalf("Routes = %#v, want one route metadata entry", exposure.Routes)
	}
	metadata := exposure.Routes[0]
	if metadata.FrontendProtocol != "HTTPS" || metadata.BackendProtocol != "HTTPS" || metadata.BackendProtocolVersion != "GRPC" {
		t.Fatalf("protocol metadata = %#v, want HTTPS frontend/backend and GRPC backend version", metadata)
	}
	if !metadata.BackendTLS {
		t.Fatalf("BackendTLS = false, want true for HTTPS backend: %#v", metadata)
	}
	if len(metadata.ALPN) != 1 || metadata.ALPN[0] != "h2" {
		t.Fatalf("ALPN = %#v, want h2", metadata.ALPN)
	}
}

func TestAnalyzeAWSALBAuthAnnotationsProtectOIDCAndCognito(t *testing.T) {
	for _, authType := range []string{"oidc", "cognito"} {
		t.Run(authType, func(t *testing.T) {
			inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
			objects := Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "auth-alb", "", "api-svc", map[string]string{
					"kubernetes.io/ingress.class":                               "alb",
					"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
					"alb.ingress.kubernetes.io/auth-type":                       authType,
					"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "authenticate",
				})},
			}

			got := Analyze(inv, objects)

			exposure := got[resourceRef("default", "api", "api", "container", "")]
			if exposure.InternetAccessible {
				t.Fatalf("InternetAccessible = true, want false: %#v", exposure)
			}
			if exposure.Protection == nil || exposure.Protection.Type != authType || exposure.Protection.Provider != "aws" || !exposure.Protection.Enabled {
				t.Fatalf("Protection = %#v, want enabled AWS %s auth", exposure.Protection, authType)
			}
			requireEvidence(t, exposure, "AWS ALB Ingress default/auth-alb uses "+authType+" authentication")
		})
	}
}

func TestAnalyzeAWSALBAuthAllowUnauthenticatedRemainsInternetAccessible(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "auth-alb", "", "api-svc", map[string]string{
			"kubernetes.io/ingress.class":                               "alb",
			"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
			"alb.ingress.kubernetes.io/auth-type":                       "oidc",
			"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "allow",
		})},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true when unauthenticated action is allow: %#v", exposure)
	}
	if exposure.Protection != nil {
		t.Fatalf("Protection = %#v, want nil when unauthenticated action is allow", exposure.Protection)
	}
}

func TestAnalyzeAWSGatewayLoadBalancerConfigurationInternetFacing(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "aws-gw", "amazon-vpc-lattice"),
			httpRoute("default", "aws-route", "aws-gw", "api-svc"),
			loadBalancerConfiguration("default", "aws-gw", "internet-facing"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "aws" || exposure.RouteKind != "HTTPRoute" || exposure.RouteName != "aws-route" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "AWS Gateway default/aws-gw LoadBalancerConfiguration scheme is internet-facing")
}

func TestAnalyzeAWSGatewayLoadBalancerConfigurationViaInfrastructureParametersRef(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "internet-facing-lbc"),
			httpRoute("default", "aws-route", "aws-gw", "api-svc"),
			loadBalancerConfiguration("default", "internet-facing-lbc", "internet-facing"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Provider != "aws" || exposure.RouteKind != "HTTPRoute" || exposure.RouteName != "aws-route" {
		t.Fatalf("unexpected exposure metadata: %#v", exposure)
	}
	requireEvidence(t, exposure, "AWS Gateway default/aws-gw references LoadBalancerConfiguration default/internet-facing-lbc with scheme internet-facing")
}

func TestAnalyzeAWSGatewayIncludesTargetGroupProtocolMetadata(t *testing.T) {
	appProtocol := "redis"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithPortsAndAnnotations("default", "api-svc", map[string]string{"app": "api"}, nil,
			corev1.ServicePort{Name: "grpc", Port: 50051, TargetPort: intstrFromString("grpc"), Protocol: corev1.ProtocolTCP},
			corev1.ServicePort{Name: "redis", Port: 6379, TargetPort: intstrFromString("redis"), Protocol: corev1.ProtocolTCP, AppProtocol: &appProtocol},
		)},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "aws-gw", "amazon-vpc-lattice"),
			routeWithBackendRef("GRPCRoute", "default", "aws-route", "aws-gw", map[string]any{"name": "api-svc", "port": int64(50051)}),
			loadBalancerConfiguration("default", "aws-gw", "internet-facing"),
			targetGroupConfiguration("default", "api-svc-tg", "api-svc", "HTTPS", "GRPC"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if len(exposure.Routes) != 1 {
		t.Fatalf("Routes = %#v, want one route metadata entry", exposure.Routes)
	}
	metadata := exposure.Routes[0]
	if metadata.BackendProtocol != "HTTPS" || metadata.BackendProtocolVersion != "GRPC" {
		t.Fatalf("protocol metadata = %#v, want HTTPS/GRPC target group", metadata)
	}
	if !metadata.BackendTLS {
		t.Fatalf("BackendTLS = false, want true for HTTPS target group: %#v", metadata)
	}
	if len(metadata.ALPN) != 1 || metadata.ALPN[0] != "h2" {
		t.Fatalf("ALPN = %#v, want h2", metadata.ALPN)
	}
	if metadata.BackendServicePortName != "grpc" || metadata.BackendServicePort != 50051 || metadata.BackendTargetPort != "grpc" {
		t.Fatalf("service port metadata = %#v, want grpc/50051 target grpc", metadata)
	}
	if metadata.BackendServicePortProtocol != "TCP" || metadata.BackendAppProtocol != "" {
		t.Fatalf("service protocol metadata = %#v, want TCP and no appProtocol for selected grpc port", metadata)
	}
}

func TestAnalyzeGatewayRouteIgnoresCrossNamespaceBackendRefWithoutReferenceGrant(t *testing.T) {
	inv := inventoryWithWorkload("backend", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("backend", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gateway("frontend", "public-gw", "gke-l7-global-external-managed"),
			routeWithBackendRef("HTTPRoute", "frontend", "route", "public-gw", map[string]any{
				"name":      "api-svc",
				"namespace": "backend",
				"port":      int64(80),
			}),
		},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure without ReferenceGrant", got)
	}
}

func TestAnalyzeGatewayRouteAllowsCrossNamespaceBackendRefWithReferenceGrant(t *testing.T) {
	inv := inventoryWithWorkload("backend", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("backend", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gateway("frontend", "public-gw", "gke-l7-global-external-managed"),
			routeWithBackendRef("HTTPRoute", "frontend", "route", "public-gw", map[string]any{
				"name":      "api-svc",
				"namespace": "backend",
				"port":      int64(80),
			}),
			referenceGrant("backend", "allow-route", "gateway.networking.k8s.io", "HTTPRoute", "frontend", "", "Service", "api-svc"),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("backend", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true with matching ReferenceGrant: %#v", exposure)
	}
}

func TestAnalyzeUnprovisionedIngressIsExcludedAndGatewayWins(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("web", "web:v1"))
	pending := ingress("default", "pending-ing", "gce", "web-svc", nil)
	pending.Status.LoadBalancer.Ingress = nil // no load balancer provisioned
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{pending},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "public-gw", "gke-l7-global-external-managed"),
			routeWithBackendRef("HTTPRoute", "default", "route", "public-gw", map[string]any{
				"name": "web-svc",
				"port": int64(80),
			}),
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "web", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true via gateway: %#v", exposure)
	}
	if exposure.RouteKind == "Ingress" {
		t.Fatalf("expected gateway exposure to win over unprovisioned ingress, got %#v", exposure)
	}
}

func TestAnalyzeUnprovisionedIngressAloneIsNotExposed(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("web", "web:v1"))
	pending := ingress("default", "pending-ing", "gce", "web-svc", nil)
	pending.Status.LoadBalancer.Ingress = nil
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{pending},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() = %#v, want no exposure for an unprovisioned ingress", got)
	}
}

func TestAnalyzeDeclaredIncludesUnprovisionedIngress(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("web", "web:v1"))
	pending := ingress("default", "declared-ing", "gce", "web-svc", nil)
	pending.Status.LoadBalancer.Ingress = nil
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{pending},
	}

	got := AnalyzeWithOptions(inv, objects, AnalyzeOptions{Declared: true})
	exposure := got[resourceRef("default", "web", "web", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want declared public ingress: %#v", exposure)
	}
	if exposure.AssessmentBasis != "declared" {
		t.Fatalf("AssessmentBasis = %q, want declared", exposure.AssessmentBasis)
	}
	if !strings.Contains(strings.Join(exposure.Evidence, " "), "runtime status were not observed") {
		t.Fatalf("Evidence does not qualify declared exposure: %#v", exposure.Evidence)
	}
}

func TestAnalyzeDeclaredIncludesUnprovisionedLoadBalancerService(t *testing.T) {
	inv := inventoryWithWorkload("edge", "controller", map[string]string{"app": "edge"}, containerImage("controller", "edge:v1"))
	lb := service("edge", "controller", map[string]string{"app": "edge"})
	lb.Spec.Type = corev1.ServiceTypeLoadBalancer
	lb.Status.LoadBalancer.Ingress = nil

	got := AnalyzeWithOptions(inv, Objects{Services: []corev1.Service{lb}}, AnalyzeOptions{Declared: true})
	exposure := got[resourceRef("edge", "controller", "controller", "container", "")]
	if !exposure.InternetAccessible || exposure.AssessmentBasis != "declared" {
		t.Fatalf("declared LoadBalancer exposure = %#v", exposure)
	}
	if !strings.Contains(strings.Join(exposure.Evidence, " "), "declares type=LoadBalancer") {
		t.Fatalf("Evidence = %#v, want declared LoadBalancer evidence", exposure.Evidence)
	}
}

func TestAnalyzeUnstructuredKindCollisionsIgnoreUnexpectedAPIGroups(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		IngressClasses: []networkingv1.IngressClass{
			ingressClass("alb", "ingress.k8s.aws/alb", "internet-facing-params"),
		},
		Ingresses: []networkingv1.Ingress{ingress("default", "params-alb", "alb", "api-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			unstructuredWithGroup("example.com/v1", "IngressClassParams", "", "internet-facing-params", map[string]any{"scheme": "internet-facing"}),
			unstructuredWithGroup("example.com/v1", "Gateway", "default", "fake-gw", map[string]any{"gatewayClassName": "gke-l7-global-external-managed"}),
			route("HTTPRoute", "default", "fake-route", "fake-gw", "api-svc"),
		},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure from wrong API group kind collisions", got)
	}
}

func TestAnalyzeGatewayRouteKindsResolveBackendRefs(t *testing.T) {
	for _, kind := range []string{"HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute"} {
		t.Run(kind, func(t *testing.T) {
			inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
			objects := Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Unstructured: []unstructured.Unstructured{
					gateway("default", "public-gw", "gke-l7-global-external-managed"),
					route(kind, "default", "route", "public-gw", "api-svc"),
				},
			}

			got := Analyze(inv, objects)

			exposure := got[resourceRef("default", "api", "api", "container", "")]
			if !exposure.InternetAccessible {
				t.Fatalf("InternetAccessible = false, want true for %s: %#v", kind, exposure)
			}
			if exposure.RouteKind != kind {
				t.Fatalf("RouteKind = %q, want %q", exposure.RouteKind, kind)
			}
		})
	}
}

func TestAnalyzeIngressSelectorResolutionAndInitContainerRules(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"},
		containerImage("app", "web:v1"),
		initContainerImage("migrate", "migrate:v1", ""),
		initContainerImage("proxy", "proxy:v1", "Always"),
	)
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	}

	got := Analyze(inv, objects)

	app := got[resourceRef("default", "web", "app", "container", "")]
	if !app.InternetAccessible {
		t.Fatalf("app InternetAccessible = false, want true: %#v", app)
	}
	migrate := got[resourceRef("default", "web", "migrate", "initContainer", "")]
	if migrate.InternetAccessible {
		t.Fatalf("migrate InternetAccessible = true, want false: %#v", migrate)
	}
	requireEvidence(t, migrate, "init container default/web/migrate is not internet accessible because restartPolicy is not Always")
	proxy := got[resourceRef("default", "web", "proxy", "initContainer", "Always")]
	if !proxy.InternetAccessible {
		t.Fatalf("proxy InternetAccessible = false, want true: %#v", proxy)
	}
	requireEvidence(t, proxy, "sidecar init container default/web/proxy inherits exposure because restartPolicy is Always")
}

func TestAnalyzeUnknownIngressClassIsNotPublic(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "unknown", "nginx", "web-svc", nil)},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure for unknown controller", got)
	}
}

func TestResourceInventoryRequiresLabelsForSelectorResolution(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", nil, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure without workload labels", got)
	}
}

func TestAnalyzeUsesPodTemplateLabelsAndExcludesBatchControllers(t *testing.T) {
	selector := map[string]string{"app": "teller"}
	images := []model.ContainerImage{containerImage("app", "example.com/app:v1")}
	inv := &model.Inventory{Resources: []model.ResourceInventory{
		{
			Resource:  model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "rally", Name: "api"},
			Labels:    selector,
			PodLabels: map[string]string{},
			Images:    images,
		},
		{
			Resource:  model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "rally", Name: "teller"},
			Labels:    map[string]string{"name": "teller"},
			PodLabels: selector,
			Images:    images,
		},
		{
			Resource:  model.ResourceRef{APIVersion: "batch/v1", Kind: "CronJob", Namespace: "rally", Name: "voltron-db-utilities"},
			Labels:    selector,
			PodLabels: selector,
			Images:    images,
		},
	}}
	objects := Objects{
		Services:  []corev1.Service{service("rally", "teller", selector)},
		Ingresses: []networkingv1.Ingress{ingress("rally", "public-ing", "gce", "teller", nil)},
	}

	got := Analyze(inv, objects)

	want := model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "rally", Name: "teller", ContainerName: "app", ContainerType: "container"}
	if len(got) != 1 || !got[want].InternetAccessible {
		t.Fatalf("Analyze() = %#v, want only the pod-template-selected Deployment exposed", got)
	}
}

func TestAnalyzeLoadBalancerServiceExposesControllerPods(t *testing.T) {
	// An ingress-nginx controller is reached via its own type=LoadBalancer Service,
	// not via any Ingress backend. The LB Service should mark the controller pods
	// internet-reachable.
	svc := service("ingress-nginx", "ingress-nginx-controller", map[string]string{"app.kubernetes.io/component": "controller"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
	inv := inventoryWithWorkload("ingress-nginx", "ingress-nginx-controller",
		map[string]string{"app.kubernetes.io/component": "controller"},
		containerImage("controller", "registry.k8s.io/ingress-nginx/controller:v1"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})
	ref := resourceRef("ingress-nginx", "ingress-nginx-controller", "controller", "container", "")
	if !got[ref].InternetAccessible {
		t.Fatalf("controller pod should be internet-reachable via type=LoadBalancer; got %+v", got[ref])
	}
	if got[ref].RouteKind != "Service/LoadBalancer" {
		t.Errorf("RouteKind = %q, want Service/LoadBalancer", got[ref].RouteKind)
	}
}

func TestAnalyzeLoadBalancerServiceNegativeConfigMapOverride(t *testing.T) {
	svc := service("ingress-nginx", "ingress-nginx-controller", map[string]string{"app.kubernetes.io/component": "controller"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
	inv := inventoryWithWorkload("ingress-nginx", "ingress-nginx-controller",
		map[string]string{"app.kubernetes.io/component": "controller"},
		containerImage("controller", "registry.k8s.io/ingress-nginx/controller:v1"))

	got := Analyze(inv, Objects{
		Services:                      []corev1.Service{svc},
		NotInternetAccessibleServices: []string{"ingress-nginx/ingress-nginx-controller"},
	})
	ex := got[resourceRef("ingress-nginx", "ingress-nginx-controller", "controller", "container", "")]
	if ex.InternetAccessible {
		t.Fatalf("ConfigMap-negative Service must suppress LoadBalancer inference; got %+v", ex)
	}
	requireEvidence(t, ex, "Service ingress-nginx/ingress-nginx-controller declared not internet-reachable by cluster ConfigMap notInternetAccessibleServices")
}

func TestAnalyzeLoadBalancerServiceLabelTrueWinsOverNegativeConfigMapOverride(t *testing.T) {
	svc := service("ingress-nginx", "ingress-nginx-controller", map[string]string{"app.kubernetes.io/component": "controller"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
	svc.Labels = map[string]string{"vdr.fedramp.io/internet-reachable": "true"}
	inv := inventoryWithWorkload("ingress-nginx", "ingress-nginx-controller",
		map[string]string{"app.kubernetes.io/component": "controller"},
		containerImage("controller", "registry.k8s.io/ingress-nginx/controller:v1"))

	got := Analyze(inv, Objects{
		Services:                      []corev1.Service{svc},
		NotInternetAccessibleServices: []string{"ingress-nginx/ingress-nginx-controller"},
	})
	ex := got[resourceRef("ingress-nginx", "ingress-nginx-controller", "controller", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("Service label=true must win over central negative override; got %+v", ex)
	}
}

func TestAnalyzeAWSLoadBalancerServiceIncludesALPNPolicyMetadata(t *testing.T) {
	httpAppProtocol := "kubernetes.io/h2c"
	redisAppProtocol := "redis"
	svc := serviceWithAnnotations("default", "nlb", map[string]string{"app": "api"}, map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-scheme":      "internet-facing",
		"service.beta.kubernetes.io/aws-load-balancer-alpn-policy": "HTTP2Preferred",
	})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Spec.Ports = []corev1.ServicePort{
		{Name: "http", Port: 80, TargetPort: intstrFromInt(8080), Protocol: corev1.ProtocolTCP, AppProtocol: &httpAppProtocol},
		{Name: "redis", Port: 6379, TargetPort: intstrFromString("redis"), Protocol: corev1.ProtocolTCP, AppProtocol: &redisAppProtocol},
	}
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "nlb.example.com"}}
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})

	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if len(exposure.Routes) != 2 {
		t.Fatalf("Routes = %#v, want one Service route metadata entry per exposed Service port", exposure.Routes)
	}
	metadata := exposure.Routes[0]
	if metadata.Kind != "Service/LoadBalancer" || metadata.ALPNPolicy != "HTTP2Preferred" {
		t.Fatalf("service route metadata = %#v, want Service/LoadBalancer with HTTP2Preferred ALPN policy", metadata)
	}
	if len(metadata.ALPN) != 2 || metadata.ALPN[0] != "h2" || metadata.ALPN[1] != "http/1.1" {
		t.Fatalf("ALPN = %#v, want h2 and http/1.1", metadata.ALPN)
	}
	if metadata.BackendServicePortName != "http" || metadata.BackendServicePort != 80 || metadata.BackendTargetPort != "8080" || metadata.BackendAppProtocol != "kubernetes.io/h2c" {
		t.Fatalf("first route service port metadata = %#v, want http/80 target 8080 appProtocol h2c", metadata)
	}
	redis := exposure.Routes[1]
	if redis.BackendServicePortName != "redis" || redis.BackendServicePort != 6379 || redis.BackendTargetPort != "redis" || redis.BackendAppProtocol != "redis" {
		t.Fatalf("second route service port metadata = %#v, want redis/6379 target redis appProtocol redis", redis)
	}
}

func TestAnalyzeInternalLoadBalancerServiceNotExposed(t *testing.T) {
	svc := serviceWithAnnotations("default", "internal-lb", map[string]string{"app": "x"},
		map[string]string{"networking.gke.io/load-balancer-type": "Internal"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "10.0.0.5"}}
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})
	ref := resourceRef("default", "x", "app", "container", "")
	if got[ref].InternetAccessible {
		t.Errorf("internal-scheme LB must not be internet-reachable; got %+v", got[ref])
	}
}

func TestAnalyzeUnprovisionedLoadBalancerServiceNotExposed(t *testing.T) {
	svc := service("default", "lb", map[string]string{"app": "x"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer // no Status address yet
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})
	ref := resourceRef("default", "x", "app", "container", "")
	if got[ref].InternetAccessible {
		t.Errorf("unprovisioned LB must not be internet-reachable; got %+v", got[ref])
	}
}

func nodePortService(labelValue string) corev1.Service {
	svc := service("default", "np", map[string]string{"app": "x"})
	svc.Spec.Type = corev1.ServiceTypeNodePort
	svc.Spec.Ports = []corev1.ServicePort{{Port: 80, NodePort: 30080}}
	if labelValue != "" {
		svc.Labels = map[string]string{"vdr.fedramp.io/internet-reachable-nodePort": labelValue}
	}
	return svc
}

func TestAnalyzeNodePortUnlabeledIsAdvisoryMentioningLabel(t *testing.T) {
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))
	got := Analyze(inv, Objects{Services: []corev1.Service{nodePortService("")}})
	ex := got[resourceRef("default", "x", "app", "container", "")]
	if ex.InternetAccessible {
		t.Errorf("unlabeled NodePort must not be counted internet-reachable")
	}
	if ex.AssessmentStatus != "unassessed" {
		t.Errorf("AssessmentStatus = %q, want unassessed", ex.AssessmentStatus)
	}
	if ex.RouteKind != "Service/NodePort" || len(ex.Evidence) == 0 {
		t.Fatalf("NodePort should be an advisory with evidence; got %+v", ex)
	}
	if !strings.Contains(strings.Join(ex.Evidence, " "), "vdr.fedramp.io/internet-reachable-nodePort") {
		t.Errorf("advisory evidence should mention the label; got %v", ex.Evidence)
	}
}

func TestAnalyzeNodePortLabelTrueIsInternetReachable(t *testing.T) {
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))
	got := Analyze(inv, Objects{Services: []corev1.Service{nodePortService("true")}})
	ex := got[resourceRef("default", "x", "app", "container", "")]
	if !ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "attested" {
		t.Errorf("NodePort labeled true should be internet-reachable assessed/attested; got %+v", ex)
	}
}

func TestAnalyzeNodePortLabelFalseNotReachable(t *testing.T) {
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))
	got := Analyze(inv, Objects{Services: []corev1.Service{nodePortService("false")}})
	ex := got[resourceRef("default", "x", "app", "container", "")]
	if ex.InternetAccessible || ex.AssessmentStatus != "assessed" || ex.AssessmentBasis != "attested" {
		t.Errorf("NodePort labeled false must be non-reachable assessed/attested; got %+v", ex)
	}
	if ex.RouteKind != "Service/NodePort" {
		t.Errorf("RouteKind = %q, want Service/NodePort", ex.RouteKind)
	}
	if !strings.Contains(strings.Join(ex.Evidence, "\n"), "justification:") {
		t.Errorf("NodePort labeled false should include justification evidence; got %v", ex.Evidence)
	}
}

func TestAnalyzeIngressClassLabeledInternetReachable(t *testing.T) {
	// An nginx-class Ingress is normally ignored (unknown class), but labeling the
	// IngressClass internet-reachable=true (e.g. nginx fronted by a standalone-NEG L7 LB
	// built outside the cluster) makes every backend behind that class count.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		IngressClasses: []networkingv1.IngressClass{
			labeledIngressClass("nginx", map[string]string{"vdr.fedramp.io/internet-reachable": "true"}),
		},
	}

	got := Analyze(inv, objects)

	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("workload behind labeled IngressClass should be internet-reachable; got %+v", ex)
	}
	if ex.RouteKind != "Ingress" || ex.RouteName != "nginx-ing" {
		t.Errorf("unexpected exposure metadata: %+v", ex)
	}
	requireEvidence(t, ex, "IngressClass nginx labeled vdr.fedramp.io/internet-reachable=true")
}

func TestAnalyzeIngressClassLabeledFalseSuppressesPublicClass(t *testing.T) {
	// A "false" label wins even over a built-in public class such as gce.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		IngressClasses: []networkingv1.IngressClass{
			labeledIngressClass("gce", map[string]string{"vdr.fedramp.io/internet-reachable": "false"}),
		},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("IngressClass labeled false must suppress exposure; got %#v", got)
	}
}

func TestAnalyzeServiceLabeledInternetReachable(t *testing.T) {
	// A ClusterIP controller Service (no Ingress, no type=LoadBalancer) gets surfaced by
	// the operator label — the standalone-NEG controller-pod case.
	svc := service("ingress-nginx", "ingress-nginx-controller", map[string]string{"app.kubernetes.io/component": "controller"})
	svc.Labels = map[string]string{"vdr.fedramp.io/internet-reachable": "true"}
	inv := inventoryWithWorkload("ingress-nginx", "ingress-nginx-controller",
		map[string]string{"app.kubernetes.io/component": "controller"},
		containerImage("controller", "registry.k8s.io/ingress-nginx/controller:v1"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})

	ex := got[resourceRef("ingress-nginx", "ingress-nginx-controller", "controller", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("ClusterIP Service labeled true should mark workloads reachable; got %+v", ex)
	}
	if ex.RouteKind != "Service" {
		t.Errorf("RouteKind = %q, want Service", ex.RouteKind)
	}
	requireEvidence(t, ex, "Service ingress-nginx/ingress-nginx-controller explicitly marked internet-reachable by label vdr.fedramp.io/internet-reachable=true.")
}

func TestAnalyzeServiceLabeledFalseSuppressesLoadBalancer(t *testing.T) {
	svc := service("default", "lb", map[string]string{"app": "x"})
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
	svc.Labels = map[string]string{"vdr.fedramp.io/internet-reachable": "false"}
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})

	ex := got[resourceRef("default", "x", "app", "container", "")]
	if ex.InternetAccessible {
		t.Errorf("Service labeled false must suppress LoadBalancer exposure; got %+v", ex)
	}
}

func TestAnalyzeServiceLabelPrecedenceOverNodePortLabel(t *testing.T) {
	svc := nodePortService("false") // -nodePort label says not reachable
	svc.Labels["vdr.fedramp.io/internet-reachable"] = "true"
	inv := inventoryWithWorkload("default", "x", map[string]string{"app": "x"}, containerImage("app", "img"))

	got := Analyze(inv, Objects{Services: []corev1.Service{svc}})

	ex := got[resourceRef("default", "x", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("generic internet-reachable label should win over -nodePort label; got %+v", ex)
	}
	if ex.RouteKind != "Service" {
		t.Errorf("RouteKind = %q, want Service", ex.RouteKind)
	}
}

func TestAnalyzeIngressClassDeclaredInternetAccessibleByConfigMap(t *testing.T) {
	// An nginx-class Ingress is normally ignored (unknown class). Listing the class name
	// in the cluster ConfigMap's internetAccessibleIngressClasses makes every backend
	// behind that class count — without labeling any resource.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:                         []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses:                        []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		InternetAccessibleIngressClasses: []string{"nginx"},
	}

	got := Analyze(inv, objects)

	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("workload behind ConfigMap-declared IngressClass should be internet-reachable; got %+v", ex)
	}
	if ex.RouteKind != "Ingress" || ex.RouteName != "nginx-ing" {
		t.Errorf("unexpected exposure metadata: %+v", ex)
	}
	requireEvidence(t, ex, "IngressClass nginx declared internet-accessible by cluster ConfigMap internetAccessibleIngressClasses")
}

func TestAnalyzeIngressClassLabelFalseWinsOverConfigMapList(t *testing.T) {
	// An explicit per-class label=false wins even when the class is listed in the ConfigMap.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		IngressClasses: []networkingv1.IngressClass{
			labeledIngressClass("nginx", map[string]string{"vdr.fedramp.io/internet-reachable": "false"}),
		},
		InternetAccessibleIngressClasses: []string{"nginx"},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("IngressClass labeled false must win over ConfigMap list; got %#v", got)
	}
}

func TestAnalyzeIngressClassPositiveConfigMapListWinsOverNegativeList(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:                            []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses:                           []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		InternetAccessibleIngressClasses:    []string{"nginx"},
		NotInternetAccessibleIngressClasses: []string{"nginx"},
	}

	got := Analyze(inv, objects)
	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("positive IngressClass list must win over conflicting negative list; got %+v", ex)
	}
}

func TestAnalyzeIngressClassLabelTrueWinsOverNegativeConfigMapList(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:  []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses: []networkingv1.Ingress{ingress("default", "nginx-ing", "nginx", "web-svc", nil)},
		IngressClasses: []networkingv1.IngressClass{
			labeledIngressClass("nginx", map[string]string{"vdr.fedramp.io/internet-reachable": "true"}),
		},
		NotInternetAccessibleIngressClasses: []string{"nginx"},
	}

	got := Analyze(inv, objects)
	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("IngressClass label=true must win over negative ConfigMap list; got %+v", ex)
	}
}

func TestAnalyzeIngressClassNegativeConfigMapListSuppressesBuiltInPublicClass(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:                            []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Ingresses:                           []networkingv1.Ingress{ingress("default", "gce-ing", "gce", "web-svc", nil)},
		NotInternetAccessibleIngressClasses: []string{"gce"},
	}

	if got := Analyze(inv, objects); len(got) != 0 {
		t.Fatalf("negative ConfigMap list must suppress built-in public IngressClass; got %#v", got)
	}
}

func TestAnalyzeGatewayClassDeclaredInternetAccessibleByConfigMap(t *testing.T) {
	// A non-built-in Gateway class (e.g. istio) is normally not public. Listing it in the
	// cluster ConfigMap's internetAccessibleGatewayClasses makes its route backends count.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "custom-gw", "istio"),
			httpRoute("default", "custom-route", "custom-gw", "web-svc"),
		},
		InternetAccessibleGatewayClasses: []string{"istio"},
	}

	got := Analyze(inv, objects)

	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("workload behind ConfigMap-declared GatewayClass should be internet-reachable; got %+v", ex)
	}
	if ex.RouteKind != "HTTPRoute" || ex.RouteName != "custom-route" {
		t.Errorf("unexpected exposure metadata: %+v", ex)
	}
	requireEvidence(t, ex, "Gateway default/custom-gw uses class istio declared internet-accessible by cluster ConfigMap internetAccessibleGatewayClasses")
}

func TestAnalyzeGatewayClassPositiveConfigMapListWinsOverNegativeList(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:                            []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured:                        []unstructured.Unstructured{gateway("default", "custom-gw", "istio"), httpRoute("default", "custom-route", "custom-gw", "web-svc")},
		InternetAccessibleGatewayClasses:    []string{"istio"},
		NotInternetAccessibleGatewayClasses: []string{"istio"},
	}

	got := Analyze(inv, objects)
	ex := got[resourceRef("default", "web", "app", "container", "")]
	if !ex.InternetAccessible {
		t.Fatalf("positive GatewayClass list must win over conflicting negative list; got %+v", ex)
	}
}

func TestAnalyzeGatewayClassNegativeConfigMapListSuppressesBuiltInPublicClass(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services:                            []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured:                        []unstructured.Unstructured{gateway("default", "gke-gw", "gke-l7-global-external-managed"), httpRoute("default", "gke-route", "gke-gw", "web-svc")},
		NotInternetAccessibleGatewayClasses: []string{"gke-l7-global-external-managed"},
	}

	if got := Analyze(inv, objects); len(got) != 0 {
		t.Fatalf("negative ConfigMap list must suppress built-in public GatewayClass; got %#v", got)
	}
}

func TestAnalyzeGatewayClassNegativeConfigMapListSuppressesAWSLoadBalancerConfiguration(t *testing.T) {
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "aws-gw", "amazon-vpc-lattice"),
			httpRoute("default", "aws-route", "aws-gw", "api-svc"),
			loadBalancerConfiguration("default", "aws-gw", "internet-facing"),
		},
		NotInternetAccessibleGatewayClasses: []string{"amazon-vpc-lattice"},
	}

	if got := Analyze(inv, objects); len(got) != 0 {
		t.Fatalf("negative GatewayClass list must suppress AWS LoadBalancerConfiguration evidence; got %#v", got)
	}
}

func TestAnalyzeGatewayClassNotDeclaredIsNotPublic(t *testing.T) {
	// Regression: without the ConfigMap list, a non-built-in Gateway class stays private.
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{service("default", "web-svc", map[string]string{"app": "web"})},
		Unstructured: []unstructured.Unstructured{
			gateway("default", "custom-gw", "istio"),
			httpRoute("default", "custom-route", "custom-gw", "web-svc"),
		},
	}

	got := Analyze(inv, objects)

	if len(got) != 0 {
		t.Fatalf("Analyze() returned %#v, want no exposure for undeclared Gateway class", got)
	}
}

func TestClassOverridesFromConfigMap(t *testing.T) {
	data := map[string]string{
		ConfigKeyInternetAccessibleIngressClasses:    "- nginx\n- traefik\n",
		ConfigKeyInternetAccessibleGatewayClasses:    "istio, envoy-gateway",
		ConfigKeyNotInternetAccessibleIngressClasses: "private-nginx, nginx",
		ConfigKeyNotInternetAccessibleGatewayClasses: "private-istio, istio",
		ConfigKeyNotInternetAccessibleServices:       "ingress-nginx/controller",
	}
	ingress, gateway, notIngress, notGateway, notServices, conflicts := ClassOverridesFromConfigMap(data)
	if got, want := strings.Join(ingress, ","), "nginx,traefik"; got != want {
		t.Errorf("ingress classes = %q, want %q", got, want)
	}
	if got, want := strings.Join(gateway, ","), "istio,envoy-gateway"; got != want {
		t.Errorf("gateway classes = %q, want %q", got, want)
	}
	if got, want := strings.Join(notIngress, ","), "private-nginx"; got != want {
		t.Errorf("not internet ingress classes = %q, want %q", got, want)
	}
	if got, want := strings.Join(notGateway, ","), "private-istio"; got != want {
		t.Errorf("not internet gateway classes = %q, want %q", got, want)
	}
	if got, want := strings.Join(notServices, ","), "ingress-nginx/controller"; got != want {
		t.Errorf("not internet services = %q, want %q", got, want)
	}
	if got, want := len(conflicts), 2; got != want {
		t.Fatalf("conflicts = %d, want %d: %v", got, want, conflicts)
	}
	if !strings.Contains(conflicts[0], "treating it as internet-accessible") ||
		!strings.Contains(conflicts[1], "treating it as internet-accessible") {
		t.Fatalf("conflicts must report positive-wins resolution: %v", conflicts)
	}
}

func TestParseClassList(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{"empty", "", nil},
		{"whitespace", "   \n  ", nil},
		{"yaml block list", "- nginx\n- traefik", []string{"nginx", "traefik"}},
		{"yaml flow list", "[nginx, traefik]", []string{"nginx", "traefik"}},
		{"single scalar", "nginx", []string{"nginx"}},
		{"comma separated", "nginx, traefik ,istio", []string{"nginx", "traefik", "istio"}},
		{"newline separated", "nginx\ntraefik\n", []string{"nginx", "traefik"}},
		{"dedup and blanks", "nginx,,nginx, traefik", []string{"nginx", "traefik"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseClassList(tt.raw)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("parseClassList(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

func inventoryWithWorkload(namespace, name string, labels map[string]string, images ...model.ContainerImage) *model.Inventory {
	return &model.Inventory{
		Resources: []model.ResourceInventory{{
			Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name},
			Labels:   labels,
			Images:   images,
		}},
	}
}

func containerImage(name, image string) model.ContainerImage {
	return model.ContainerImage{Name: name, ContainerType: "container", ImageRef: image}
}

func initContainerImage(name, image, restartPolicy string) model.ContainerImage {
	return model.ContainerImage{Name: name, ContainerType: "initContainer", ImageRef: image, RestartPolicy: restartPolicy}
}

func resourceRef(namespace, workload, containerName, containerType, restartPolicy string) model.ResourceRef {
	return model.ResourceRef{
		APIVersion:    "apps/v1",
		Kind:          "Deployment",
		Namespace:     namespace,
		Name:          workload,
		ContainerName: containerName,
		ContainerType: containerType,
		RestartPolicy: restartPolicy,
	}
}

func service(namespace, name string, selector map[string]string) corev1.Service {
	return serviceWithAnnotations(namespace, name, selector, nil)
}

func serviceWithAnnotations(namespace, name string, selector, annotations map[string]string) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
		Spec:       corev1.ServiceSpec{Selector: selector},
	}
}

func serviceWithPortsAndAnnotations(namespace, name string, selector, annotations map[string]string, ports ...corev1.ServicePort) corev1.Service {
	return corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
		Spec:       corev1.ServiceSpec{Selector: selector, Ports: ports},
	}
}

func servicePort(name string, port int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: port}
}

func intstrFromInt(value int) intstr.IntOrString {
	return intstr.FromInt(value)
}

func intstrFromString(value string) intstr.IntOrString {
	return intstr.FromString(value)
}

func ingress(namespace, name, className, serviceName string, annotations map[string]string) networkingv1.Ingress {
	return ingressWithBackendPort(namespace, name, className, serviceName, networkingv1.ServiceBackendPort{Number: 80}, annotations)
}

func ingressWithServicePortName(namespace, name, className, serviceName, servicePortName string, annotations map[string]string) networkingv1.Ingress {
	return ingressWithBackendPort(namespace, name, className, serviceName, networkingv1.ServiceBackendPort{Name: servicePortName}, annotations)
}

func ingressWithBackendPort(namespace, name, className, serviceName string, port networkingv1.ServiceBackendPort, annotations map[string]string) networkingv1.Ingress {
	pathType := networkingv1.PathTypePrefix
	ing := networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{
				IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
					Paths: []networkingv1.HTTPIngressPath{{
						PathType: &pathType,
						Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
							Name: serviceName,
							Port: port,
						}},
					}},
				}},
			}},
		},
	}
	if className != "" {
		ing.Spec.IngressClassName = &className
	}
	// Provisioned ingress: a load balancer address is assigned. Tests that need an
	// unprovisioned ingress clear this explicitly.
	ing.Status.LoadBalancer.Ingress = []networkingv1.IngressLoadBalancerIngress{{IP: "203.0.113.10"}}
	return ing
}

func ingressClass(name, controller, paramsName string) networkingv1.IngressClass {
	return networkingv1.IngressClass{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: networkingv1.IngressClassSpec{
			Controller: controller,
			Parameters: &networkingv1.IngressClassParametersReference{
				APIGroup: strPtr("elbv2.k8s.aws"),
				Kind:     "IngressClassParams",
				Name:     paramsName,
			},
		},
	}
}

func labeledIngressClass(name string, labels map[string]string) networkingv1.IngressClass {
	return networkingv1.IngressClass{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
	}
}

func gateway(namespace, name, className string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{"gatewayClassName": className},
	}}
}

func gatewayWithInfrastructureParametersRef(namespace, name, className, loadBalancerConfigName string) unstructured.Unstructured {
	gateway := gateway(namespace, name, className)
	gateway.Object["spec"].(map[string]any)["infrastructure"] = map[string]any{
		"parametersRef": map[string]any{
			"group": "gateway.k8s.aws",
			"kind":  "LoadBalancerConfiguration",
			"name":  loadBalancerConfigName,
		},
	}
	return gateway
}

func httpRoute(namespace, name, gatewayName, serviceName string) unstructured.Unstructured {
	return route("HTTPRoute", namespace, name, gatewayName, serviceName)
}

func route(kind, namespace, name, gatewayName, serviceName string) unstructured.Unstructured {
	return routeWithBackendRef(kind, namespace, name, gatewayName, map[string]any{"name": serviceName, "port": int64(80)})
}

func routeWithBackendRef(kind, namespace, name, gatewayName string, backendRef map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       kind,
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": gatewayName}},
			"rules": []any{map[string]any{
				"backendRefs": []any{backendRef},
			}},
		},
	}}
}

func referenceGrant(namespace, name, fromGroup, fromKind, fromNamespace, toGroup, toKind, toName string) unstructured.Unstructured {
	to := map[string]any{"group": toGroup, "kind": toKind}
	if toName != "" {
		to["name"] = toName
	}
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1beta1",
		"kind":       "ReferenceGrant",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{
			"from": []any{map[string]any{
				"group":     fromGroup,
				"kind":      fromKind,
				"namespace": fromNamespace,
			}},
			"to": []any{to},
		},
	}}
}

func unstructuredWithGroup(apiVersion, kind, namespace, name string, spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": spec,
	}}
}

func gcpBackendPolicyIAP(namespace, name, serviceName string, enabled bool) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.gke.io/v1",
		"kind":       "GCPBackendPolicy",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{
			"default": map[string]any{"iap": map[string]any{"enabled": enabled}},
			"targetRef": map[string]any{
				"group": "",
				"kind":  "Service",
				"name":  serviceName,
			},
		},
	}}
}

func gcpBackendPolicyCloudArmor(namespace, name, serviceName, policyName string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.gke.io/v1",
		"kind":       "GCPBackendPolicy",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{
			"default": map[string]any{"securityPolicy": policyName},
			"targetRef": map[string]any{
				"group": "",
				"kind":  "Service",
				"name":  serviceName,
			},
		},
	}}
}

func backendConfigIAP(namespace, name string, enabled bool) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cloud.google.com/v1",
		"kind":       "BackendConfig",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{"iap": map[string]any{"enabled": enabled}},
	}}
}

func ingressClassParams(name, scheme string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "elbv2.k8s.aws/v1beta1",
		"kind":       "IngressClassParams",
		"metadata":   map[string]any{"name": name},
		"spec":       map[string]any{"scheme": scheme},
	}}
}

func loadBalancerConfiguration(namespace, gatewayName, scheme string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.k8s.aws/v1beta1",
		"kind":       "LoadBalancerConfiguration",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      gatewayName,
		},
		"spec": map[string]any{"scheme": scheme},
	}}
}

func targetGroupConfiguration(namespace, name, serviceName, protocol, protocolVersion string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.k8s.aws/v1beta1",
		"kind":       "TargetGroupConfiguration",
		"metadata": map[string]any{
			"namespace": namespace,
			"name":      name,
		},
		"spec": map[string]any{
			"targetReference": map[string]any{"name": serviceName},
			"protocol":        protocol,
			"protocolVersion": protocolVersion,
		},
	}}
}

func TestAnalyzeGKEIngressBackendConfigCloudArmorKeepsExposurePublic(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/backend-config": `{"default":"web-armor"}`,
		})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			{Object: map[string]any{
				"apiVersion": "cloud.google.com/v1",
				"kind":       "BackendConfig",
				"metadata":   map[string]any{"namespace": "default", "name": "web-armor"},
				"spec":       map[string]any{"securityPolicy": map[string]any{"name": "prod-armor"}},
			}},
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true because Cloud Armor is WAF not auth proxy: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Enabled {
		t.Fatalf("Protection = %#v, want non-nil Protection with Enabled=false", exposure.Protection)
	}
	if exposure.Protection.SecurityPolicy == nil || exposure.Protection.SecurityPolicy.Type != "cloud-armor" || exposure.Protection.SecurityPolicy.Name != "prod-armor" {
		t.Fatalf("SecurityPolicy = %#v, want cloud-armor prod-armor", exposure.Protection.SecurityPolicy)
	}
	requireEvidence(t, exposure, "GKE BackendConfig default/web-armor attaches Cloud Armor policy prod-armor to Service default/web-svc")
}

func TestAnalyzeGKEIngressBackendConfigIAPAndCloudArmorCoexist(t *testing.T) {
	inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
	objects := Objects{
		Services: []corev1.Service{serviceWithAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/backend-config": `{"default":"web-both"}`,
		})},
		Ingresses: []networkingv1.Ingress{ingress("default", "public-ing", "gce", "web-svc", nil)},
		Unstructured: []unstructured.Unstructured{
			{Object: map[string]any{
				"apiVersion": "cloud.google.com/v1",
				"kind":       "BackendConfig",
				"metadata":   map[string]any{"namespace": "default", "name": "web-both"},
				"spec": map[string]any{
					"iap":            map[string]any{"enabled": true},
					"securityPolicy": map[string]any{"name": "prod-armor"},
				},
			}},
		},
	}

	got := Analyze(inv, objects)

	exposure := got[resourceRef("default", "web", "app", "container", "")]
	if exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = true, want false when IAP is enabled: %#v", exposure)
	}
	if exposure.Protection == nil || !exposure.Protection.Enabled || exposure.Protection.Type != "iap" {
		t.Fatalf("Protection = %#v, want enabled IAP", exposure.Protection)
	}
	if exposure.Protection.SecurityPolicy == nil || exposure.Protection.SecurityPolicy.Name != "prod-armor" {
		t.Fatalf("SecurityPolicy = %#v, want prod-armor alongside IAP", exposure.Protection.SecurityPolicy)
	}
}

func TestAnalyzeAWSALBIngressWAFAnnotations(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/prod-acl/abc-123"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))

	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Ingresses: []networkingv1.Ingress{
			ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme":        "internet-facing",
				"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
			}),
		},
	}
	got := Analyze(inv, objects)
	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true when only WAF is attached: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.Enabled || exposure.Protection.SecurityPolicy == nil {
		t.Fatalf("Protection = %#v, want SecurityPolicy with Enabled=false", exposure.Protection)
	}
	if exposure.Protection.SecurityPolicy.Type != "aws-waf" || exposure.Protection.SecurityPolicy.Name != wafARN {
		t.Fatalf("SecurityPolicy = %#v, want aws-waf %s", exposure.Protection.SecurityPolicy, wafARN)
	}

	// Explicit "none" must not be treated as a WAF attachment.
	objectsNone := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Ingresses: []networkingv1.Ingress{
			ingress("default", "alb-no-waf", "alb", "api-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme":        "internet-facing",
				"alb.ingress.kubernetes.io/wafv2-acl-arn": "none",
			}),
		},
	}
	gotNone := Analyze(inv, objectsNone)
	if p := gotNone[resourceRef("default", "api", "api", "container", "")].Protection; p != nil {
		t.Fatalf("Protection = %#v, want nil for wafv2-acl-arn=none", p)
	}
}

func TestAnalyzeAWSGatewayLoadBalancerConfigurationWAF(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/gw-acl/xyz-789"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	lbc := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.k8s.aws/v1beta1",
		"kind":       "LoadBalancerConfiguration",
		"metadata":   map[string]any{"namespace": "default", "name": "internet-facing-lbc"},
		"spec": map[string]any{
			"scheme": "internet-facing",
			"wafV2":  map[string]any{"webACL": wafARN},
		},
	}}
	objects := Objects{
		Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
		Unstructured: []unstructured.Unstructured{
			gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "internet-facing-lbc"),
			httpRoute("default", "aws-route", "aws-gw", "api-svc"),
			lbc,
		},
	}
	got := Analyze(inv, objects)
	exposure := got[resourceRef("default", "api", "api", "container", "")]
	if !exposure.InternetAccessible {
		t.Fatalf("InternetAccessible = false, want true: %#v", exposure)
	}
	if exposure.Protection == nil || exposure.Protection.SecurityPolicy == nil || exposure.Protection.SecurityPolicy.Name != wafARN {
		t.Fatalf("Protection = %#v, want aws-waf %s", exposure.Protection, wafARN)
	}
}

func TestMergeExposureFailsClosedWhenAnyPublicRouteLacksWAF(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/prod-acl/abc-123"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	wafIng := ingress("default", "a-waf-ing", "alb", "api-svc", map[string]string{
		"alb.ingress.kubernetes.io/scheme":        "internet-facing",
		"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
	})
	bareIng := ingress("default", "z-bare-ing", "alb", "api-svc", map[string]string{
		"alb.ingress.kubernetes.io/scheme": "internet-facing",
	})
	for name, ingresses := range map[string][]networkingv1.Ingress{
		"waf_then_bare": {wafIng, bareIng},
		"bare_then_waf": {bareIng, wafIng},
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(inv, Objects{
				Services:  []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: ingresses,
			})
			exposure := got[resourceRef("default", "api", "api", "container", "")]
			if !exposure.InternetAccessible {
				t.Fatalf("InternetAccessible = false, want true")
			}
			if exposure.Protection != nil && exposure.Protection.SecurityPolicy != nil {
				t.Fatalf("SecurityPolicy = %#v, want nil when a second public route lacks WAF", exposure.Protection.SecurityPolicy)
			}
		})
	}
}

func TestAnalyzeAWSALBAuthAndWAFCoexistenceAndServiceOverrides(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/prod-acl/abc-123"
	cases := []struct {
		name              string
		ingressAnns       map[string]string
		serviceAnns       map[string]string
		wantAccessible    bool
		wantAuthEnabled   bool
		wantAuthType      string
		wantSecurityName  string
	}{
		{
			name: "oidc authenticate with WAF",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
				"alb.ingress.kubernetes.io/auth-type":                       "oidc",
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "authenticate",
				"alb.ingress.kubernetes.io/wafv2-acl-arn":                   wafARN,
			},
			wantAccessible:   false,
			wantAuthEnabled:  true,
			wantAuthType:     "oidc",
			wantSecurityName: wafARN,
		},
		{
			name: "cognito deny with WAF",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
				"alb.ingress.kubernetes.io/auth-type":                       "cognito",
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "deny",
				"alb.ingress.kubernetes.io/wafv2-acl-arn":                   wafARN,
			},
			wantAccessible:   false,
			wantAuthEnabled:  true,
			wantAuthType:     "cognito",
			wantSecurityName: wafARN,
		},
		{
			name: "oidc allow unauthenticated with WAF stays public",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
				"alb.ingress.kubernetes.io/auth-type":                       "oidc",
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "allow",
				"alb.ingress.kubernetes.io/wafv2-acl-arn":                   wafARN,
			},
			wantAccessible:   true,
			wantAuthEnabled:  false,
			wantSecurityName: wafARN,
		},
		{
			name: "service auth-type=none overrides ingress oidc while keeping ingress WAF",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
				"alb.ingress.kubernetes.io/auth-type":                       "oidc",
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "authenticate",
				"alb.ingress.kubernetes.io/wafv2-acl-arn":                   wafARN,
			},
			serviceAnns: map[string]string{
				"alb.ingress.kubernetes.io/auth-type": "none",
			},
			wantAccessible:   true,
			wantAuthEnabled:  false,
			wantSecurityName: wafARN,
		},
		{
			name: "service auth-on-unauthenticated-request=allow overrides ingress authenticate",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":                          "internet-facing",
				"alb.ingress.kubernetes.io/auth-type":                       "oidc",
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "authenticate",
				"alb.ingress.kubernetes.io/wafv2-acl-arn":                   wafARN,
			},
			serviceAnns: map[string]string{
				"alb.ingress.kubernetes.io/auth-on-unauthenticated-request": "allow",
			},
			wantAccessible:   true,
			wantAuthEnabled:  false,
			wantSecurityName: wafARN,
		},
		{
			name: "service-level auth-type=oidc protects service even when ingress omits auth",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme":        "internet-facing",
				"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
			},
			serviceAnns: map[string]string{
				"alb.ingress.kubernetes.io/auth-type": "oidc",
			},
			wantAccessible:   false,
			wantAuthEnabled:  true,
			wantAuthType:     "oidc",
			wantSecurityName: wafARN,
		},
		{
			name: "service-level WAF annotation is ignored",
			ingressAnns: map[string]string{
				"alb.ingress.kubernetes.io/scheme": "internet-facing",
			},
			serviceAnns: map[string]string{
				"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
			},
			wantAccessible:   true,
			wantAuthEnabled:  false,
			wantSecurityName: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
			got := Analyze(inv, Objects{
				Services:  []corev1.Service{serviceWithAnnotations("default", "api-svc", map[string]string{"app": "api"}, tc.serviceAnns)},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "api-svc", tc.ingressAnns)},
			})
			ex := got[resourceRef("default", "api", "api", "container", "")]
			if ex.InternetAccessible != tc.wantAccessible {
				t.Fatalf("InternetAccessible = %v, want %v: %#v", ex.InternetAccessible, tc.wantAccessible, ex)
			}
			gotEnabled := ex.Protection != nil && ex.Protection.Enabled
			if gotEnabled != tc.wantAuthEnabled {
				t.Fatalf("Protection.Enabled = %v, want %v: %#v", gotEnabled, tc.wantAuthEnabled, ex.Protection)
			}
			if tc.wantAuthEnabled && ex.Protection.Type != tc.wantAuthType {
				t.Fatalf("Protection.Type = %q, want %q", ex.Protection.Type, tc.wantAuthType)
			}
			gotWAF := ""
			if ex.Protection != nil && ex.Protection.SecurityPolicy != nil {
				gotWAF = ex.Protection.SecurityPolicy.Name
			}
			if gotWAF != tc.wantSecurityName {
				t.Fatalf("SecurityPolicy.Name = %q, want %q: %#v", gotWAF, tc.wantSecurityName, ex.Protection)
			}
		})
	}

	t.Run("multi-service ingress scopes service auth-type to target service only", func(t *testing.T) {
		inv := &model.Inventory{
			Resources: []model.ResourceInventory{
				{
					Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "pub"},
					Labels:   map[string]string{"app": "pub"},
					Images:   []model.ContainerImage{containerImage("pub", "pub:v1")},
				},
				{
					Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "admin"},
					Labels:   map[string]string{"app": "admin"},
					Images:   []model.ContainerImage{containerImage("admin", "admin:v1")},
				},
			},
		}
		ing := networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "multi-svc-alb",
				Annotations: map[string]string{
					"alb.ingress.kubernetes.io/scheme":        "internet-facing",
					"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
				},
			},
			Spec: networkingv1.IngressSpec{
				IngressClassName: strPtr("alb"),
				Rules: []networkingv1.IngressRule{{
					IngressRuleValue: networkingv1.IngressRuleValue{
						HTTP: &networkingv1.HTTPIngressRuleValue{
							Paths: []networkingv1.HTTPIngressPath{
								{Path: "/pub", Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "pub-svc", Port: networkingv1.ServiceBackendPort{Number: 80}}}},
								{Path: "/admin", Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "admin-svc", Port: networkingv1.ServiceBackendPort{Number: 80}}}},
							},
						},
					},
				}},
			},
		}
		ing.Status.LoadBalancer.Ingress = []networkingv1.IngressLoadBalancerIngress{{IP: "203.0.113.10"}}
		got := Analyze(inv, Objects{
			Services: []corev1.Service{
				service("default", "pub-svc", map[string]string{"app": "pub"}),
				serviceWithAnnotations("default", "admin-svc", map[string]string{"app": "admin"}, map[string]string{
					"alb.ingress.kubernetes.io/auth-type": "oidc",
				}),
			},
			Ingresses: []networkingv1.Ingress{ing},
		})
		pubEx := got[resourceRef("default", "pub", "pub", "container", "")]
		if !pubEx.InternetAccessible || pubEx.Protection == nil || pubEx.Protection.Enabled || pubEx.Protection.SecurityPolicy == nil {
			t.Fatalf("pub exposure = %#v, want public with WAF and Enabled=false", pubEx)
		}
		adminEx := got[resourceRef("default", "admin", "admin", "container", "")]
		if adminEx.InternetAccessible || adminEx.Protection == nil || !adminEx.Protection.Enabled || adminEx.Protection.SecurityPolicy == nil {
			t.Fatalf("admin exposure = %#v, want protected with OIDC and WAF", adminEx)
		}
	})
}

func TestAnalyzeAlternateWAFFieldsIngressClassParamsAndClassOverrides(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/prod-acl/abc-123"
	cases := []struct {
		name             string
		objects          Objects
		wantAccessible   bool
		wantProvider     string
		wantClassBasis   string
		wantAuthEnabled  bool
		wantSecurityName string
	}{
		{
			name: "alb.ingress.kubernetes.io/waf-acl-id",
			objects: Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme":     "internet-facing",
					"alb.ingress.kubernetes.io/waf-acl-id": "legacy-waf-id",
				})},
			},
			wantAccessible:   true,
			wantProvider:     "aws",
			wantClassBasis:   "observed",
			wantSecurityName: "legacy-waf-id",
		},
		{
			name: "alb.ingress.kubernetes.io/wafv2-acl-name",
			objects: Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme":         "internet-facing",
					"alb.ingress.kubernetes.io/wafv2-acl-name": "prod-acl-name",
				})},
			},
			wantAccessible:   true,
			wantProvider:     "aws",
			wantClassBasis:   "observed",
			wantSecurityName: "prod-acl-name",
		},
		{
			name: "alb.ingress.kubernetes.io/web-acl-id",
			objects: Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme":     "internet-facing",
					"alb.ingress.kubernetes.io/web-acl-id": "web-acl-legacy",
				})},
			},
			wantAccessible:   true,
			wantProvider:     "aws",
			wantClassBasis:   "observed",
			wantSecurityName: "web-acl-legacy",
		},
		{
			name: "wafv2-acl-arn=none short-circuits and ignores waf-acl-id",
			objects: Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme":        "internet-facing",
					"alb.ingress.kubernetes.io/wafv2-acl-arn": "NONE",
					"alb.ingress.kubernetes.io/waf-acl-id":    "stale-waf-id",
				})},
			},
			wantAccessible: true,
			wantProvider:   "aws",
			wantClassBasis: "observed",
		},
		{
			name: "IngressClassParams wafv2AclArn overrides Ingress annotation on custom ALB IngressClass",
			objects: Objects{
				Services:       []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				IngressClasses: []networkingv1.IngressClass{ingressClass("secure-alb", "ingress.k8s.aws/alb", "secure-params")},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "secure-alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/wafv2-acl-arn": "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/ing-acl/111",
				})},
				Unstructured: []unstructured.Unstructured{
					unstructuredWithGroup("elbv2.k8s.aws/v1beta1", "IngressClassParams", "", "secure-params", map[string]any{
						"scheme":      "internet-facing",
						"wafv2AclArn": wafARN,
					}),
				},
			},
			wantAccessible:   true,
			wantProvider:     "aws",
			wantClassBasis:   "observed",
			wantSecurityName: wafARN,
		},
		{
			name: "IngressClassParams wafv2AclName=none suppresses Ingress WAF annotation",
			objects: Objects{
				Services:       []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				IngressClasses: []networkingv1.IngressClass{ingressClass("secure-alb", "eks.amazonaws.com/alb", "none-params")},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "secure-alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/scheme":        "internet-facing",
					"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
				})},
				Unstructured: []unstructured.Unstructured{
					unstructuredWithGroup("elbv2.k8s.aws/v1beta1", "IngressClassParams", "", "none-params", map[string]any{
						"scheme":       "internet-facing",
						"wafv2AclName": "none",
					}),
				},
			},
			wantAccessible: true,
			wantProvider:   "aws",
			wantClassBasis: "observed",
		},
		{
			name: "positive ConfigMap override preserves aws provider and OIDC/WAF",
			objects: Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				IngressClasses: []networkingv1.IngressClass{
					{ObjectMeta: metav1.ObjectMeta{Name: "custom-alb"}, Spec: networkingv1.IngressClassSpec{Controller: "ingress.k8s.aws/alb"}},
				},
				Ingresses: []networkingv1.Ingress{ingress("default", "alb-ing", "custom-alb", "api-svc", map[string]string{
					"alb.ingress.kubernetes.io/auth-type":     "oidc",
					"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
				})},
				InternetAccessibleIngressClasses: []string{"custom-alb"},
			},
			wantAccessible:   false,
			wantProvider:     "aws",
			wantClassBasis:   "attested",
			wantAuthEnabled:  true,
			wantSecurityName: wafARN,
		},
		{
			name: "positive ConfigMap override preserves gke provider and BackendConfig IAP/Armor",
			objects: Objects{
				Services: []corev1.Service{serviceWithAnnotations("default", "api-svc", map[string]string{"app": "api"}, map[string]string{
					"cloud.google.com/backend-config": `{"default":"web-armor"}`,
				})},
				IngressClasses: []networkingv1.IngressClass{
					{ObjectMeta: metav1.ObjectMeta{Name: "custom-gce"}, Spec: networkingv1.IngressClassSpec{Controller: "k8s.io/ingress-gce"}},
				},
				Ingresses: []networkingv1.Ingress{ingress("default", "gke-ing", "custom-gce", "api-svc", nil)},
				Unstructured: []unstructured.Unstructured{
					{Object: map[string]any{
						"apiVersion": "cloud.google.com/v1",
						"kind":       "BackendConfig",
						"metadata":   map[string]any{"namespace": "default", "name": "web-armor"},
						"spec": map[string]any{
							"iap":            map[string]any{"enabled": true},
							"securityPolicy": map[string]any{"name": "prod-armor"},
						},
					}},
				},
				InternetAccessibleIngressClasses: []string{"custom-gce"},
			},
			wantAccessible:   false,
			wantProvider:     "gke",
			wantClassBasis:   "attested",
			wantAuthEnabled:  true,
			wantSecurityName: "prod-armor",
		},
		{
			name: "built-in public gce class stays observed when listed in internetAccessibleIngressClasses",
			objects: Objects{
				Services:                         []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses:                        []networkingv1.Ingress{ingress("default", "gce-ing", "gce", "api-svc", nil)},
				InternetAccessibleIngressClasses: []string{"gce"},
			},
			wantAccessible: true,
			wantProvider:   "gke",
			wantClassBasis: "observed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
			got := Analyze(inv, tc.objects)
			ex := got[resourceRef("default", "api", "api", "container", "")]
			if ex.InternetAccessible != tc.wantAccessible {
				t.Fatalf("InternetAccessible = %v, want %v: %#v", ex.InternetAccessible, tc.wantAccessible, ex)
			}
			if ex.Provider != tc.wantProvider {
				t.Fatalf("Provider = %q, want %q", ex.Provider, tc.wantProvider)
			}
			classProvider, _, classBasis, _ := classifyIngress(
				tc.objects.Ingresses[0],
				indexIngressClasses(tc.objects.IngressClasses),
				indexIngressClassParams(tc.objects.Unstructured),
				stringSet(tc.objects.InternetAccessibleIngressClasses),
				stringSet(tc.objects.NotInternetAccessibleIngressClasses),
			)
			if classProvider != tc.wantProvider || classBasis != tc.wantClassBasis {
				t.Fatalf("classifyIngress() = (%q, %q), want (%q, %q)", classProvider, classBasis, tc.wantProvider, tc.wantClassBasis)
			}
			gotEnabled := ex.Protection != nil && ex.Protection.Enabled
			if gotEnabled != tc.wantAuthEnabled {
				t.Fatalf("Protection.Enabled = %v, want %v: %#v", gotEnabled, tc.wantAuthEnabled, ex.Protection)
			}
			gotPolicy := ""
			if ex.Protection != nil && ex.Protection.SecurityPolicy != nil {
				gotPolicy = ex.Protection.SecurityPolicy.Name
			}
			if gotPolicy != tc.wantSecurityName {
				t.Fatalf("SecurityPolicy.Name = %q, want %q: %#v", gotPolicy, tc.wantSecurityName, ex.Protection)
			}
		})
	}

	t.Run("non-AWS controller on IngressClass alb is rejected", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
		got := Analyze(inv, Objects{
			Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
			IngressClasses: []networkingv1.IngressClass{
				{ObjectMeta: metav1.ObjectMeta{Name: "alb"}, Spec: networkingv1.IngressClassSpec{Controller: "k8s.io/ingress-nginx"}},
			},
			Ingresses: []networkingv1.Ingress{ingress("default", "fake-alb", "alb", "api-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme":        "internet-facing",
				"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
			})},
		})
		if len(got) != 0 {
			t.Fatalf("expected non-AWS controller owning class alb to be rejected, got %#v", got)
		}
	})

	t.Run("awsLoadBalancerConfigWAF field and disablement variants", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			spec     map[string]any
			wantName string
		}{
			{
				name:     "wafV2.enabled=false suppresses webACL",
				spec:     map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"enabled": false, "webACL": wafARN}},
				wantName: "",
			},
			{
				name:     "wafV2.webACL=none short-circuits top-level wafv2ACLArn",
				spec:     map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": "none"}, "wafv2ACLArn": wafARN},
				wantName: "",
			},
			{
				name:     "wafV2.aclArn",
				spec:     map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"aclArn": "acl-arn-1"}},
				wantName: "acl-arn-1",
			},
			{
				name:     "wafv2.webACLArn",
				spec:     map[string]any{"scheme": "internet-facing", "wafv2": map[string]any{"webACLArn": "web-acl-arn-1"}},
				wantName: "web-acl-arn-1",
			},
			{
				name:     "wafV2.aclName",
				spec:     map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"aclName": "acl-name-1"}},
				wantName: "acl-name-1",
			},
			{
				name:     "top-level wafv2ACLArn",
				spec:     map[string]any{"scheme": "internet-facing", "wafv2ACLArn": "top-acl-arn"},
				wantName: "top-acl-arn",
			},
			{
				name:     "top-level wafv2ACLName",
				spec:     map[string]any{"scheme": "internet-facing", "wafv2ACLName": "top-acl-name"},
				wantName: "top-acl-name",
			},
			{
				name:     "top-level wafv2ACLArn=none short-circuits wafv2ACLName",
				spec:     map[string]any{"scheme": "internet-facing", "wafv2ACLArn": "none", "wafv2ACLName": "top-acl-name"},
				wantName: "",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lbc := unstructuredWithGroup("gateway.k8s.aws/v1", "LoadBalancerConfiguration", "default", "lbc", tc.spec)
				got := awsLoadBalancerConfigWAF(lbc)
				gotName := ""
				if got != nil {
					gotName = got.Name
				}
				if gotName != tc.wantName {
					t.Fatalf("awsLoadBalancerConfigWAF() = %q, want %q", gotName, tc.wantName)
				}
			})
		}
	})
}

func TestAnalyzeAWSGatewayMultipleLBCsAndRouteKinds(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/gw-acl/xyz-789"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	makeLBC := func(name string, spec map[string]any) unstructured.Unstructured {
		return unstructuredWithGroup("gateway.k8s.aws/v1", "LoadBalancerConfiguration", "default", name, spec)
	}

	t.Run("unbound name-match LBC does not fabricate WAF", func(t *testing.T) {
		got := Analyze(inv, Objects{
			Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "aws-gw", "aws-alb"),
				httpRoute("default", "aws-route", "aws-gw", "api-svc"),
				makeLBC("aws-gw", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}}),
			},
		})
		ex := got[resourceRef("default", "api", "api", "container", "")]
		if !ex.InternetAccessible || ex.Protection != nil {
			t.Fatalf("expected public exposure without fabricated WAF, got %#v", ex)
		}
	})

	t.Run("explicit parametersRef WAF beats name-match heuristic in both object orders", func(t *testing.T) {
		gw := gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "waf-lbc")
		hr := httpRoute("default", "aws-route", "aws-gw", "api-svc")
		nameMatch := makeLBC("aws-gw", map[string]any{"scheme": "internet-facing"})
		paramWAF := makeLBC("waf-lbc", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}})
		for name, lbcs := range map[string][]unstructured.Unstructured{
			"name_match_first": {nameMatch, paramWAF},
			"param_waf_first":  {paramWAF, nameMatch},
		} {
			t.Run(name, func(t *testing.T) {
				objs := Objects{
					Services:     []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Unstructured: append([]unstructured.Unstructured{gw, hr}, lbcs...),
				}
				ex := Analyze(inv, objs)[resourceRef("default", "api", "api", "container", "")]
				if !ex.InternetAccessible || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != wafARN {
					t.Fatalf("expected explicit parametersRef WAF %s, got %#v", wafARN, ex)
				}
			})
		}
	})

	t.Run("conflicting explicit LBCs fail closed on WAF in both orders", func(t *testing.T) {
		gw := gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "param-lbc")
		hr := httpRoute("default", "aws-route", "aws-gw", "api-svc")
		internalTarget := makeLBC("target-internal", map[string]any{
			"scheme":    "internal",
			"targetRef": map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "aws-gw"},
		})
		publicParam := makeLBC("param-lbc", map[string]any{
			"scheme": "internet-facing",
			"wafV2":  map[string]any{"webACL": wafARN},
		})
		publicTarget := makeLBC("target-public", map[string]any{
			"scheme":    "internet-facing",
			"targetRef": map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "aws-gw"},
			"wafV2":     map[string]any{"webACL": wafARN},
		})
		schemelessParam := makeLBC("param-lbc", map[string]any{})

		for name, objs := range map[string][]unstructured.Unstructured{
			"internal_target_and_public_waf_param":  {gw, hr, internalTarget, publicParam},
			"public_waf_target_and_schemeless_param": {gw, hr, publicTarget, schemelessParam},
		} {
			t.Run(name, func(t *testing.T) {
				ex := Analyze(inv, Objects{
					Services:     []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Unstructured: objs,
				})[resourceRef("default", "api", "api", "container", "")]
				if !ex.InternetAccessible {
					t.Fatalf("expected public exposure, got %#v", ex)
				}
				if ex.Protection != nil && ex.Protection.SecurityPolicy != nil {
					t.Fatalf("expected fail-closed WAF strip, got %#v", ex.Protection)
				}
			})
		}
	})

	t.Run("scheme-less parametersRef LBC applies WAF on ConfigMap-public GatewayClass", func(t *testing.T) {
		got := Analyze(inv, Objects{
			Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
			Unstructured: []unstructured.Unstructured{
				gatewayWithInfrastructureParametersRef("default", "aws-gw", "custom-aws-alb", "schemeless-waf"),
				httpRoute("default", "aws-route", "aws-gw", "api-svc"),
				makeLBC("schemeless-waf", map[string]any{"wafV2": map[string]any{"webACL": wafARN}}),
			},
			InternetAccessibleGatewayClasses: []string{"custom-aws-alb"},
		})
		ex := got[resourceRef("default", "api", "api", "container", "")]
		if !ex.InternetAccessible || ex.Provider != "aws" || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != wafARN {
			t.Fatalf("expected public aws exposure with WAF %s, got %#v", wafARN, ex)
		}
	})

	t.Run("L4/passthrough routes and aws-nlb do not receive L7 WAF or IAP", func(t *testing.T) {
		for _, kind := range []string{"TCPRoute", "TLSRoute", "UDPRoute"} {
			t.Run("aws_"+kind, func(t *testing.T) {
				got := Analyze(inv, Objects{
					Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Unstructured: []unstructured.Unstructured{
						gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "waf-lbc"),
						route(kind, "default", "l4-route", "aws-gw", "api-svc"),
						makeLBC("waf-lbc", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}}),
					},
				})
				ex := got[resourceRef("default", "api", "api", "container", "")]
				if !ex.InternetAccessible || ex.Protection != nil {
					t.Fatalf("%s should remain public without L7 WAF: %#v", kind, ex)
				}
			})
			t.Run("gke_"+kind, func(t *testing.T) {
				got := Analyze(inv, Objects{
					Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Unstructured: []unstructured.Unstructured{
						gateway("default", "gke-gw", "gke-l7-global-external-managed"),
						route(kind, "default", "l4-route", "gke-gw", "api-svc"),
						gcpBackendPolicyIAP("default", "iap-bp", "api-svc", true),
					},
				})
				ex := got[resourceRef("default", "api", "api", "container", "")]
				if !ex.InternetAccessible || ex.Protection != nil {
					t.Fatalf("GKE %s should not receive L7 IAP GCPBackendPolicy: %#v", kind, ex)
				}
			})
		}

		t.Run("aws-nlb Gateway excludes AWS WAF even on HTTPRoute", func(t *testing.T) {
			got := Analyze(inv, Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Unstructured: []unstructured.Unstructured{
					gatewayWithInfrastructureParametersRef("default", "nlb-gw", "aws-nlb", "waf-lbc"),
					httpRoute("default", "http-route", "nlb-gw", "api-svc"),
					makeLBC("waf-lbc", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}}),
				},
			})
			ex := got[resourceRef("default", "api", "api", "container", "")]
			if !ex.InternetAccessible || ex.Protection != nil {
				t.Fatalf("aws-nlb Gateway should not attach L7 AWS WAF: %#v", ex)
			}
		})

		t.Run("GRPCRoute on aws-alb Gateway attaches AWS WAF", func(t *testing.T) {
			got := Analyze(inv, Objects{
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Unstructured: []unstructured.Unstructured{
					gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "waf-lbc"),
					route("GRPCRoute", "default", "grpc-route", "aws-gw", "api-svc"),
					makeLBC("waf-lbc", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}}),
				},
			})
			ex := got[resourceRef("default", "api", "api", "container", "")]
			if !ex.InternetAccessible || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != wafARN {
				t.Fatalf("GRPCRoute should attach L7 AWS WAF: %#v", ex)
			}
		})

		t.Run("HTTPRoute + TLSRoute on WAF Gateway fails closed in both orders", func(t *testing.T) {
			gw := gatewayWithInfrastructureParametersRef("default", "aws-gw", "aws-alb", "waf-lbc")
			lbc := makeLBC("waf-lbc", map[string]any{"scheme": "internet-facing", "wafV2": map[string]any{"webACL": wafARN}})
			hr := httpRoute("default", "http-route", "aws-gw", "api-svc")
			tr := route("TLSRoute", "default", "tls-route", "aws-gw", "api-svc")
			for name, routes := range map[string][]unstructured.Unstructured{
				"http_then_tls": {gw, lbc, hr, tr},
				"tls_then_http": {gw, lbc, tr, hr},
			} {
				t.Run(name, func(t *testing.T) {
					ex := Analyze(inv, Objects{
						Services:     []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
						Unstructured: routes,
					})[resourceRef("default", "api", "api", "container", "")]
					if !ex.InternetAccessible || (ex.Protection != nil && ex.Protection.SecurityPolicy != nil) {
						t.Fatalf("mixed HTTPRoute+TLSRoute must fail closed without SecurityPolicy: %#v", ex)
					}
				})
			}
		})
	})
}

func TestMergeExposureMatrixInitContainersBypassesAndDeepCopy(t *testing.T) {
	wafARN := "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/prod-acl/abc-123"
	inv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
	appRef := resourceRef("default", "api", "api", "container", "")

	t.Run("cross-family Ingress WAF + Gateway no WAF fails closed in both orders", func(t *testing.T) {
		wafIng := ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		gw := gateway("default", "gke-gw", "gke-l7-global-external-managed")
		hr := httpRoute("default", "gke-route", "gke-gw", "api-svc")

		for name, objs := range map[string]Objects{
			"ingress_and_gateway": {
				Services:     []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses:    []networkingv1.Ingress{wafIng},
				Unstructured: []unstructured.Unstructured{gw, hr},
			},
			"gateway_and_second_ingress": {
				Services: []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
				Ingresses: []networkingv1.Ingress{
					ingress("default", "gce-bare", "gce", "api-svc", nil),
					wafIng,
				},
			},
		} {
			t.Run(name, func(t *testing.T) {
				ex := Analyze(inv, objs)[appRef]
				if !ex.InternetAccessible || (ex.Protection != nil && ex.Protection.SecurityPolicy != nil) {
					t.Fatalf("expected public exposure with stripped SecurityPolicy, got %#v", ex)
				}
			})
		}
	})

	t.Run("Ingress WAF + public LoadBalancer Service fails closed in both mergeExposure orders", func(t *testing.T) {
		wafEx := model.Exposure{
			InternetAccessible: true,
			RouteKind:          "Ingress",
			RouteName:          "waf-ing",
			Routes:             []model.RouteMetadata{{Kind: "Ingress", Name: "waf-ing"}},
			Protection: &model.AccessProtection{
				Provider:       "aws",
				SecurityPolicy: &model.SecurityPolicy{Type: "aws-waf", Name: wafARN, Provider: "aws"},
			},
		}
		lbEx := model.Exposure{
			InternetAccessible: true,
			RouteKind:          "Service/LoadBalancer",
			RouteName:          "api-lb",
			Routes:             []model.RouteMetadata{{Kind: "Service/LoadBalancer", Name: "api-lb"}},
		}
		for name, pair := range map[string][2]model.Exposure{
			"waf_then_lb": {wafEx, lbEx},
			"lb_then_waf": {lbEx, wafEx},
		} {
			t.Run(name, func(t *testing.T) {
				res := map[model.ResourceRef]model.Exposure{}
				mergeExposure(res, appRef, pair[0])
				mergeExposure(res, appRef, pair[1])
				ex := res[appRef]
				if !ex.InternetAccessible || (ex.Protection != nil && ex.Protection.SecurityPolicy != nil) {
					t.Fatalf("expected stripped SecurityPolicy, got %#v", ex)
				}
			})
		}
	})

	t.Run("Ingress WAF + NodePort Service (unlabeled keeps WAF, labeled true strips WAF in both orders)", func(t *testing.T) {
		wafIng := ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		for _, npVal := range []string{"", "true"} {
			svc := service("default", "api-svc", map[string]string{"app": "api"})
			svc.Spec.Type = corev1.ServiceTypeNodePort
			svc.Spec.Ports = []corev1.ServicePort{{Port: 80, NodePort: 30080}}
			if npVal != "" {
				svc.Labels = map[string]string{nodePortReachableLabel: npVal}
			}
			ex := Analyze(inv, Objects{Services: []corev1.Service{svc}, Ingresses: []networkingv1.Ingress{wafIng}})[appRef]
			if !ex.InternetAccessible {
				t.Fatalf("expected public exposure, got %#v", ex)
			}
			hasWAF := ex.Protection != nil && ex.Protection.SecurityPolicy != nil
			wantWAF := npVal == ""
			if hasWAF != wantWAF {
				t.Fatalf("npVal=%q: hasWAF=%v, want %v (%#v)", npVal, hasWAF, wantWAF, ex.Protection)
			}
		}
	})

	t.Run("two public routes both carrying WAF preserve SecurityPolicy", func(t *testing.T) {
		wafIng1 := ingress("default", "alb-waf-1", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		wafIng2 := ingress("default", "alb-waf-2", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		ex := Analyze(inv, Objects{
			Services:  []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
			Ingresses: []networkingv1.Ingress{wafIng1, wafIng2},
		})[appRef]
		if !ex.InternetAccessible || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != wafARN {
			t.Fatalf("expected preserved SecurityPolicy %s, got %#v", wafARN, ex)
		}
	})

	t.Run("two auth-protected routes with partial WAF strip SecurityPolicy in both orders", func(t *testing.T) {
		authWAF := ingress("default", "a-auth-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/auth-type":     "oidc",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		authBare := ingress("default", "z-auth-bare", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":    "internet-facing",
			"alb.ingress.kubernetes.io/auth-type": "oidc",
		})
		for name, ings := range map[string][]networkingv1.Ingress{
			"waf_then_bare": {authWAF, authBare},
			"bare_then_waf": {authBare, authWAF},
		} {
			t.Run(name, func(t *testing.T) {
				ex := Analyze(inv, Objects{
					Services:  []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Ingresses: ings,
				})[appRef]
				if ex.InternetAccessible {
					t.Fatalf("InternetAccessible = true, want false")
				}
				if ex.Protection == nil || !ex.Protection.Enabled {
					t.Fatalf("Protection.Enabled = false, want true: %#v", ex.Protection)
				}
				if ex.Protection.SecurityPolicy != nil {
					t.Fatalf("SecurityPolicy = %#v, want nil when second auth route lacks WAF", ex.Protection.SecurityPolicy)
				}
				if len(ex.Routes) != 2 {
					t.Fatalf("Routes len = %d, want 2", len(ex.Routes))
				}
			})
		}
	})

	t.Run("auth-protected route prefers over NodePort advisory regardless of order", func(t *testing.T) {
		authEx := model.Exposure{
			InternetAccessible: false,
			RouteKind:          "Ingress",
			RouteName:          "auth-ing",
			Protection:         &model.AccessProtection{Type: "oidc", Enabled: true, Provider: "aws"},
		}
		npEx := model.Exposure{
			InternetAccessible: false,
			RouteKind:          "Service/NodePort",
			RouteName:          "np-svc",
		}
		for name, pair := range map[string][2]model.Exposure{
			"auth_then_np": {authEx, npEx},
			"np_then_auth": {npEx, authEx},
		} {
			t.Run(name, func(t *testing.T) {
				res := map[model.ResourceRef]model.Exposure{}
				mergeExposure(res, appRef, pair[0])
				mergeExposure(res, appRef, pair[1])
				ex := res[appRef]
				if ex.InternetAccessible || ex.Protection == nil || !ex.Protection.Enabled {
					t.Fatalf("expected Enabled auth protection, got %#v", ex)
				}
			})
		}
	})

	t.Run("initContainer order-independence and non-sidecar SecurityPolicy clearing", func(t *testing.T) {
		initInv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"},
			containerImage("app", "api:v1"),
			initContainerImage("init", "init:v1", ""),
			initContainerImage("sidecar", "sidecar:v1", "Always"),
		)
		initRef := resourceRef("default", "api", "init", "initContainer", "")
		sidecarRef := resourceRef("default", "api", "sidecar", "initContainer", "Always")

		wafIng := ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		bareIng := ingress("default", "alb-bare", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme": "internet-facing",
		})
		for name, ings := range map[string][]networkingv1.Ingress{
			"waf_only":      {wafIng},
			"waf_then_bare": {wafIng, bareIng},
			"bare_then_waf": {bareIng, wafIng},
		} {
			t.Run(name, func(t *testing.T) {
				got := Analyze(initInv, Objects{
					Services:  []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
					Ingresses: ings,
				})
				initEx := got[initRef]
				if initEx.InternetAccessible || initEx.Protection != nil {
					t.Fatalf("non-sidecar initContainer must have InternetAccessible=false and Protection=nil, got %#v", initEx)
				}
				sidecarEx := got[sidecarRef]
				wantSidecarWAF := name == "waf_only"
				gotSidecarWAF := sidecarEx.Protection != nil && sidecarEx.Protection.SecurityPolicy != nil
				if !sidecarEx.InternetAccessible || gotSidecarWAF != wantSidecarWAF {
					t.Fatalf("sidecar initContainer = %#v, want InternetAccessible=true, WAF=%v", sidecarEx, wantSidecarWAF)
				}
			})
		}

		t.Run("auth-proxy route + bare public LB strips auth from non-sidecar initContainer", func(t *testing.T) {
			authIng := ingress("default", "alb-auth", "alb", "api-svc", map[string]string{
				"alb.ingress.kubernetes.io/scheme":    "internet-facing",
				"alb.ingress.kubernetes.io/auth-type": "oidc",
			})
			lbSvc := service("default", "api-svc", map[string]string{"app": "api"})
			lbSvc.Spec.Type = corev1.ServiceTypeLoadBalancer
			lbSvc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "203.0.113.10"}}
			got := Analyze(initInv, Objects{
				Services:  []corev1.Service{lbSvc},
				Ingresses: []networkingv1.Ingress{authIng},
			})
			initEx := got[initRef]
			if initEx.InternetAccessible || initEx.Protection != nil {
				t.Fatalf("non-sidecar initContainer must not retain auth Protection when workload has bare public LB: %#v", initEx)
			}
		})
	})

	t.Run("Declared mode preserves WAF SecurityPolicy and marks basis declared", func(t *testing.T) {
		unprov := ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		unprov.Status.LoadBalancer.Ingress = nil
		got := AnalyzeWithOptions(inv, Objects{
			Services:  []corev1.Service{service("default", "api-svc", map[string]string{"app": "api"})},
			Ingresses: []networkingv1.Ingress{unprov},
		}, AnalyzeOptions{Declared: true})
		ex := got[appRef]
		if !ex.InternetAccessible || ex.AssessmentBasis != "declared" || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != wafARN {
			t.Fatalf("unexpected declared WAF exposure: %#v", ex)
		}
	})

	t.Run("GKE BackendConfig port-name precedence fails closed against plain BackendConfig", func(t *testing.T) {
		got := Analyze(inv, Objects{
			Services: []corev1.Service{
				serviceWithPortsAndAnnotations("default", "api-svc", map[string]string{"app": "api"}, map[string]string{
					"cloud.google.com/backend-config": `{"ports":{"http":"plain-bc","80":"protected-bc"}}`,
				}, servicePort("http", 80)),
			},
			Ingresses: []networkingv1.Ingress{ingress("default", "gce-ing", "gce", "api-svc", nil)},
			Unstructured: []unstructured.Unstructured{
				{Object: map[string]any{
					"apiVersion": "cloud.google.com/v1",
					"kind":       "BackendConfig",
					"metadata":   map[string]any{"namespace": "default", "name": "plain-bc"},
					"spec":       map[string]any{"timeoutSec": int64(30)},
				}},
				{Object: map[string]any{
					"apiVersion": "cloud.google.com/v1",
					"kind":       "BackendConfig",
					"metadata":   map[string]any{"namespace": "default", "name": "protected-bc"},
					"spec": map[string]any{
						"iap":            map[string]any{"enabled": true},
						"securityPolicy": map[string]any{"name": "prod-armor"},
					},
				}},
			},
		})
		ex := got[appRef]
		if !ex.InternetAccessible || ex.Protection != nil {
			t.Fatalf("ports[http]=plain-bc must override ports[80]=protected-bc: %#v", ex)
		}
	})

	t.Run("active bypass paths strip SecurityPolicy while unprovisioned Ingress keeps it", func(t *testing.T) {
		wafIng := ingress("default", "alb-waf", "alb", "api-svc", map[string]string{
			"alb.ingress.kubernetes.io/scheme":        "internet-facing",
			"alb.ingress.kubernetes.io/wafv2-acl-arn": wafARN,
		})
		for _, tc := range []struct {
			name        string
			direct      bool
			nodesPriv   bool
			extraSvc    func(*corev1.Service)
			extraIng    *networkingv1.Ingress
			wantWAF     bool
		}{
			{
				name:     "Service ExternalIPs strips WAF",
				extraSvc: func(s *corev1.Service) { s.Spec.ExternalIPs = []string{"203.0.113.99"} },
				wantWAF:  false,
			},
			{
				name:     "GKE standalone NEG exposed_ports strips WAF",
				extraSvc: func(s *corev1.Service) { s.Annotations = map[string]string{"cloud.google.com/neg": `{"exposed_ports":{"80":{"name":"neg"}}}`} },
				wantWAF:  false,
			},
			{
				name:     "provisioned unknown-class Ingress strips WAF",
				extraIng: func() *networkingv1.Ingress { i := ingress("default", "nginx-ing", "nginx", "api-svc", nil); return &i }(),
				wantWAF:  false,
			},
			{
				name:     "unprovisioned unknown-class Ingress keeps WAF",
				extraIng: func() *networkingv1.Ingress { i := ingress("default", "pending-nginx", "nginx", "api-svc", nil); i.Status.LoadBalancer.Ingress = nil; return &i }(),
				wantWAF:  true,
			},
			{
				name:      "DirectNodeAccess on non-private nodes strips WAF",
				direct:    true,
				nodesPriv: false,
				wantWAF:   false,
			},
			{
				name:      "DirectNodeAccess on private nodes keeps WAF",
				direct:    true,
				nodesPriv: true,
				wantWAF:   true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				testInv := inventoryWithWorkload("default", "api", map[string]string{"app": "api"}, containerImage("api", "api:v1"))
				testInv.Resources[0].DirectNodeAccess = tc.direct
				svc := service("default", "api-svc", map[string]string{"app": "api"})
				if tc.extraSvc != nil {
					tc.extraSvc(&svc)
				}
				ings := []networkingv1.Ingress{wafIng}
				if tc.extraIng != nil {
					ings = append(ings, *tc.extraIng)
				}
				ex := Analyze(testInv, Objects{
					NodesPrivate: tc.nodesPriv,
					Services:     []corev1.Service{svc},
					Ingresses:    ings,
				})[appRef]
				gotWAF := ex.Protection != nil && ex.Protection.SecurityPolicy != nil
				if gotWAF != tc.wantWAF {
					t.Fatalf("gotWAF=%v, want %v (%#v)", gotWAF, tc.wantWAF, ex)
				}
			})
		}
	})

	t.Run("mergeExposure and cloneExposure deep-copy isolation", func(t *testing.T) {
		orig := model.Exposure{
			InternetAccessible: true,
			Evidence:           []string{"ev-1"},
			Protection: &model.AccessProtection{
				Provider:       "aws",
				SecurityPolicy: &model.SecurityPolicy{Type: "aws-waf", Name: wafARN, Provider: "aws"},
			},
			Routes: []model.RouteMetadata{{
				Kind:      "HTTPRoute",
				Name:      "r1",
				Hostnames: []string{"a.example.com"},
				Paths:     []model.RoutePath{{Type: "PathPrefix", Value: "/v1"}},
				Headers:   []model.RouteHeader{{Type: "Exact", Name: "X-Env", Value: "prod"}},
				Rewrites:  []model.RouteRewrite{{HostnameReplace: "b.example.com"}},
				ALPN:      []string{"h2"},
			}},
		}
		res := map[model.ResourceRef]model.Exposure{}
		mergeExposure(res, appRef, orig)
		cloned := cloneExposure(orig)

		orig.Evidence[0] = "mutated-ev"
		orig.Protection.SecurityPolicy.Name = "mutated-waf"
		orig.Routes[0].Hostnames[0] = "mutated.example.com"
		orig.Routes[0].Paths[0].Value = "/mutated"
		orig.Routes[0].Headers[0].Value = "mutated"
		orig.Routes[0].Rewrites[0].HostnameReplace = "mutated"
		orig.Routes[0].ALPN[0] = "http/1.1"

		for _, ex := range []model.Exposure{res[appRef], cloned} {
			if ex.Evidence[0] != "ev-1" || ex.Protection.SecurityPolicy.Name != wafARN {
				t.Fatalf("top-level slices/pointers aliased: %#v", ex)
			}
			r := ex.Routes[0]
			if r.Hostnames[0] != "a.example.com" || r.Paths[0].Value != "/v1" || r.Headers[0].Value != "prod" || r.Rewrites[0].HostnameReplace != "b.example.com" || r.ALPN[0] != "h2" {
				t.Fatalf("RouteMetadata slices aliased: %#v", r)
			}
		}
	})
}

func TestAnalyzeGKEManagedNEGPreservesSecurityPolicy(t *testing.T) {
	appRef := resourceRef("default", "web", "app", "container", "")
	t.Run("controller-managed NEG exposed_ports covered by GKE Gateway preserves Cloud Armor", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/neg": `{"exposed_ports":{"80":{}}}`,
		}, servicePort("http", 80))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{svc},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "public-gw", "gke-l7-regional-external-managed"),
				httpRoute("default", "public-route", "public-gw", "web-svc"),
				gcpBackendPolicyCloudArmor("default", "web-armor", "web-svc", "rally-cloud-armor-policy"),
			},
		})
		ex := got[appRef]
		if !ex.InternetAccessible || ex.Protection == nil || ex.Protection.SecurityPolicy == nil || ex.Protection.SecurityPolicy.Name != "rally-cloud-armor-policy" {
			t.Fatalf("expected GKE Gateway + controller NEG to preserve Cloud Armor SecurityPolicy, got %#v", ex)
		}
	})

	t.Run("extra uncovered NEG port strips Cloud Armor fail-closed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/neg": `{"exposed_ports":{"80":{},"9090":{}}}`,
		}, servicePort("http", 80), servicePort("metrics", 9090))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{svc},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "public-gw", "gke-l7-regional-external-managed"),
				httpRoute("default", "public-route", "public-gw", "web-svc"),
				gcpBackendPolicyCloudArmor("default", "web-armor", "web-svc", "rally-cloud-armor-policy"),
			},
		})
		ex := got[appRef]
		if !ex.InternetAccessible || (ex.Protection != nil && ex.Protection.SecurityPolicy != nil) {
			t.Fatalf("expected extra uncovered NEG port 9090 to strip SecurityPolicy, got %#v", ex)
		}
	})

	t.Run("unparseable NEG port key strips Cloud Armor fail-closed", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/neg": `{"exposed_ports":{"http":{}}}`,
		}, servicePort("http", 80))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{svc},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "public-gw", "gke-l7-regional-external-managed"),
				httpRoute("default", "public-route", "public-gw", "web-svc"),
				gcpBackendPolicyCloudArmor("default", "web-armor", "web-svc", "rally-cloud-armor-policy"),
			},
		})
		ex := got[appRef]
		if !ex.InternetAccessible || (ex.Protection != nil && ex.Protection.SecurityPolicy != nil) {
			t.Fatalf("expected invalid NEG port key to strip SecurityPolicy, got %#v", ex)
		}
	})

	t.Run("controller-managed NEG covered by internal GKE Gateway stays assessed non-reachable", func(t *testing.T) {
		inv := inventoryWithWorkload("default", "web", map[string]string{"app": "web"}, containerImage("app", "web:v1"))
		svc := serviceWithPortsAndAnnotations("default", "web-svc", map[string]string{"app": "web"}, map[string]string{
			"cloud.google.com/neg": `{"exposed_ports":{"80":{}}}`,
		}, servicePort("http", 80))
		got := Analyze(inv, Objects{
			CollectionComplete: true,
			NodesPrivate:       true,
			Services:           []corev1.Service{svc},
			Unstructured: []unstructured.Unstructured{
				gateway("default", "internal-gw", "gke-l7-rilb"),
				httpRoute("default", "internal-route", "internal-gw", "web-svc"),
			},
		})
		ex := got[appRef]
		if ex.InternetAccessible || ex.AssessmentStatus != "assessed" {
			t.Fatalf("expected internal GKE Gateway with controller NEG to stay assessed non-reachable, got %#v", ex)
		}
	})
}

func requireEvidence(t *testing.T, exposure model.Exposure, want string) {
	t.Helper()
	for _, got := range exposure.Evidence {
		if got == want {
			return
		}
	}
	t.Fatalf("missing evidence %q in %#v", want, exposure.Evidence)
}

func strPtr(v string) *string {
	return &v
}
