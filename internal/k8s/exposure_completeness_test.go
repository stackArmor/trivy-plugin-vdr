package k8s

import (
	"context"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"strings"
	"testing"
)

func TestExposureCollectionCompleteness(t *testing.T) {
	for _, tc := range []struct {
		name                                       string
		opts                                       Options
		missingDynamic, forbidden, absentCRD, want bool
	}{
		{name: "complete", opts: Options{AllNamespaces: true}, want: true},
		{name: "namespace limited", opts: Options{Namespaces: []string{"default"}}},
		{name: "excluded namespace", opts: Options{AllNamespaces: true, ExcludeNamespaces: []string{"private"}}},
		{name: "no dynamic discovery", opts: Options{AllNamespaces: true}, missingDynamic: true},
		{name: "forbidden", opts: Options{AllNamespaces: true}, forbidden: true},
		{name: "absent optional CRD", opts: Options{AllNamespaces: true}, absentCRD: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			dynamic := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
			if tc.forbidden || tc.absentCRD {
				dynamic.PrependReactor("list", "gateways", func(clienttesting.Action) (bool, runtime.Object, error) {
					resource := schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}
					if tc.absentCRD {
						return true, nil, apierrors.NewNotFound(resource, "")
					}
					return true, nil, apierrors.NewForbidden(resource, "", nil)
				})
			}
			collector := &Collector{Client: client, Dynamic: dynamic}
			if tc.missingDynamic {
				collector.Dynamic = nil
			}
			objects, _, err := collector.CollectExposureObjectsWithWarnings(context.Background(), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if objects.CollectionComplete != tc.want {
				t.Fatalf("complete=%v, want %v", objects.CollectionComplete, tc.want)
			}
		})
	}
}

func TestInventoryCapturesDirectNodeAccess(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hostNetwork bool
		hostPort    int32
		want        bool
	}{
		{"ordinary", false, 0, false}, {"host network", true, 0, true}, {"host port", false, 8080, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder := inventoryBuilder{inventory: &model.Inventory{}, images: map[string]*model.ImageInventory{}}
			builder.addResource(model.ResourceRef{Kind: "Deployment", Namespace: "default", Name: "app"}, corev1.PodSpec{
				HostNetwork: tc.hostNetwork,
				Containers:  []corev1.Container{{Name: "app", Image: "app:v1", Ports: []corev1.ContainerPort{{HostPort: tc.hostPort}}}},
			}, nil, nil, nil, nil)
			if builder.inventory.Resources[0].DirectNodeAccess != tc.want {
				t.Fatal("direct node access was not captured")
			}
		})
	}
}

func TestDescribeAPIErrorLabelsAuthFailures(t *testing.T) {
	resource := schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}
	tests := []struct {
		err  error
		want string
	}{
		{apierrors.NewUnauthorized("token expired"), "authentication failed (HTTP 401 Unauthorized): "},
		{apierrors.NewForbidden(resource, "", nil), "permission denied (HTTP 403 Forbidden): "},
		{apierrors.NewServiceUnavailable("apiserver down"), "apiserver down"},
	}
	for _, tt := range tests {
		if got := describeAPIError(tt.err); !strings.HasPrefix(got, tt.want) {
			t.Errorf("describeAPIError(%v) = %q, want prefix %q", tt.err, got, tt.want)
		}
	}
}

func TestCollectExposureObjectsUsesDiscoveryToSkipAbsentCRDs(t *testing.T) {
	t.Run("uninstalled cloud and route CRDs do not trigger 403 warnings", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		client.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "apps/v1",
				APIResources: []metav1.APIResource{{Name: "deployments", Namespaced: true, Kind: "Deployment"}},
			},
			{
				GroupVersion: "gateway.networking.k8s.io/v1",
				APIResources: []metav1.APIResource{
					{Name: "gateways", Namespaced: true, Kind: "Gateway"},
					{Name: "httproutes", Namespaced: true, Kind: "HTTPRoute"},
					{Name: "grpcroutes", Namespaced: true, Kind: "GRPCRoute"},
				},
			},
		}

		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
		gw := unstructuredExposureObject("gateway.networking.k8s.io/v1", "Gateway", "default", "gw")
		gw.Object["spec"] = map[string]any{
			"gatewayClassName": "istio",
			"listeners":        []any{map[string]any{"name": "udp", "protocol": "UDP", "port": int64(53)}},
		}
		if _, err := dynamicClient.Resource(schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}).Namespace("default").Create(
			context.Background(), gw, metav1.CreateOptions{},
		); err != nil {
			t.Fatalf("create Gateway fixture: %v", err)
		}

		listed := map[string]int{}
		for _, res := range []string{"gcpbackendpolicies", "backendconfigs", "udproutes", "ingressclassparams"} {
			resourceName := res
			dynamicClient.PrependReactor("list", resourceName, func(action clienttesting.Action) (bool, runtime.Object, error) {
				listed[resourceName]++
				return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
			})
		}

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("warnings = %v, want none when discovery confirms CRDs are absent", warnings)
		}
		if !objects.CollectionComplete {
			t.Fatal("CollectionComplete = false, want true when absent CRDs are skipped via discovery")
		}
		if len(listed) != 0 {
			t.Fatalf("absent CRDs were still listed: %v", listed)
		}
	})

	t.Run("served forbidden route CRD still warns when a Gateway listener accepts it", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		client.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "gateway.networking.k8s.io/v1",
				APIResources: []metav1.APIResource{
					{Name: "gateways", Namespaced: true, Kind: "Gateway"},
					{Name: "udproutes", Namespaced: true, Kind: "UDPRoute"},
				},
			},
		}
		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
		gw := unstructuredExposureObject("gateway.networking.k8s.io/v1", "Gateway", "default", "gw")
		gw.Object["spec"] = map[string]any{
			"gatewayClassName": "istio",
			"listeners":        []any{map[string]any{"name": "udp", "protocol": "UDP", "port": int64(53)}},
		}
		if _, err := dynamicClient.Resource(schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}).Namespace("default").Create(
			context.Background(), gw, metav1.CreateOptions{},
		); err != nil {
			t.Fatalf("create Gateway fixture: %v", err)
		}
		dynamicClient.PrependReactor("list", "udproutes", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
		})

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "udproutes") {
			t.Fatalf("warnings = %v, want udproutes warning when CRD is served and accepted", warnings)
		}
		if objects.CollectionComplete {
			t.Fatal("CollectionComplete = true, want false when served udproutes CRD is forbidden")
		}
	})

	t.Run("discovery error on GroupVersion fails safe and falls back to List", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		client.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "gateway.networking.k8s.io/v1",
				APIResources: []metav1.APIResource{{Name: "gateways", Namespaced: true, Kind: "Gateway"}},
			},
		}
		client.PrependReactor("get", "resource", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "resource"}, "", nil)
		})
		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
		dynamicClient.PrependReactor("list", "gateways", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
		})

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) == 0 || !strings.Contains(warnings[0], "gateways") {
			t.Fatalf("warnings = %v, want gateways warning on discovery error fallback", warnings)
		}
		if objects.CollectionComplete {
			t.Fatal("CollectionComplete = true, want false when discovery fallback hits forbidden gateways")
		}
	})

	t.Run("H6: served API group with only unsupported version emits warning", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		client.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "gateway.networking.k8s.io/v2alpha1",
				APIResources: []metav1.APIResource{{Name: "gateways", Namespaced: true, Kind: "Gateway"}},
			},
		}
		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) == 0 || !strings.Contains(warnings[0], "gateway.networking.k8s.io") {
			t.Fatalf("warnings = %v, want unsupported-version warning for gateway.networking.k8s.io", warnings)
		}
		if objects.CollectionComplete {
			t.Fatal("CollectionComplete = true, want false when served API group has no supported version")
		}
	})

	t.Run("ServerGroups failure falls back safely to direct listing", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		client.PrependReactor("get", "group", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "group"}, "", nil)
		})
		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
		dynamicClient.PrependReactor("list", "gateways", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
		})

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) == 0 || !strings.Contains(warnings[0], "gateways") {
			t.Fatalf("warnings = %v, want gateways warning when ServerGroups fails", warnings)
		}
		if objects.CollectionComplete {
			t.Fatal("CollectionComplete = true, want false when ServerGroups fails and gateways list is forbidden")
		}
	})

	t.Run("served but irrelevant cloud CRD forbidden is ignored when discovery is active", func(t *testing.T) {
		albClass := "alb"
		client := fake.NewSimpleClientset(&networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Name: "alb-ing", Namespace: "default"},
			Spec:       networkingv1.IngressSpec{IngressClassName: &albClass},
		})
		client.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "networking.gke.io/v1",
				APIResources: []metav1.APIResource{{Name: "gcpbackendpolicies", Namespaced: true, Kind: "GCPBackendPolicy"}},
			},
		}
		dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
		dynamicClient.PrependReactor("list", "gcpbackendpolicies", func(action clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
		})

		objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
			context.Background(), Options{AllNamespaces: true},
		)
		if err != nil {
			t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("warnings = %v, want none for served but unused gcpbackendpolicies", warnings)
		}
		if !objects.CollectionComplete {
			t.Fatal("CollectionComplete = false, want true")
		}
		if len(objects.IgnoredOptionalWarnings) != 1 {
			t.Fatalf("IgnoredOptionalWarnings = %v, want 1", objects.IgnoredOptionalWarnings)
		}
	})
}

func TestCollectExposureObjectsIgnoresIrrelevantCloudCRDForbidden(t *testing.T) {
	albClass := "alb"
	gceClass := "gce"
	albIngress := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "alb-ing", Namespace: "default"},
		Spec:       networkingv1.IngressSpec{IngressClassName: &albClass},
	}
	gceIngress := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "gce-ing", Namespace: "default"},
		Spec:       networkingv1.IngressSpec{IngressClassName: &gceClass},
	}
	gkeGateway := unstructuredExposureObject("gateway.networking.k8s.io/v1", "Gateway", "default", "gke-gw")
	gkeGateway.Object["spec"] = map[string]any{"gatewayClassName": "gke-l7-global-external-managed"}
	awsGateway := unstructuredExposureObject("gateway.networking.k8s.io/v1", "Gateway", "default", "aws-gw")
	awsGateway.Object["spec"] = map[string]any{"gatewayClassName": "aws-alb"}

	for _, tc := range []struct {
		name        string
		objects     []runtime.Object
		gateways    []runtime.Object
		forbidden   []string
		wantWarning bool
	}{
		{
			name:      "AWS EKS cluster without GKE routes ignores forbidden GKE CRDs",
			objects:   []runtime.Object{albIngress},
			forbidden: []string{"gcpbackendpolicies", "backendconfigs", "referencegrants"},
		},
		{
			name:        "GKE Ingress warns on forbidden backendconfigs",
			objects:     []runtime.Object{gceIngress},
			forbidden:   []string{"backendconfigs"},
			wantWarning: true,
		},
		{
			name:        "GKE public Gateway warns on forbidden gcpbackendpolicies",
			gateways:    []runtime.Object{gkeGateway.DeepCopy()},
			forbidden:   []string{"gcpbackendpolicies"},
			wantWarning: true,
		},
		{
			name:      "GKE cluster ignores forbidden AWS CRDs",
			objects:   []runtime.Object{gceIngress},
			gateways:  []runtime.Object{gkeGateway.DeepCopy()},
			forbidden: []string{"ingressclassparams", "loadbalancerconfigurations", "targetgroupconfigurations"},
		},
		{
			name:        "AWS ALB Ingress warns on forbidden ingressclassparams",
			objects:     []runtime.Object{albIngress},
			forbidden:   []string{"ingressclassparams"},
			wantWarning: true,
		},
		{
			name:        "non-GKE Gateway warns on forbidden AWS loadbalancerconfigurations",
			gateways:    []runtime.Object{awsGateway.DeepCopy()},
			forbidden:   []string{"loadbalancerconfigurations"},
			wantWarning: true,
		},
		{
			name:        "Gateway cluster warns on forbidden referencegrants",
			gateways:    []runtime.Object{awsGateway.DeepCopy()},
			forbidden:   []string{"referencegrants"},
			wantWarning: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(tc.objects...)
			dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
			for _, obj := range tc.gateways {
				gw := obj.(*unstructured.Unstructured)
				if _, err := dynamicClient.Resource(schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}).Namespace(gw.GetNamespace()).Create(
					context.Background(), gw, metav1.CreateOptions{},
				); err != nil {
					t.Fatalf("create Gateway: %v", err)
				}
			}
			for _, res := range tc.forbidden {
				resourceName := res
				dynamicClient.PrependReactor("list", resourceName, func(action clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
				})
			}

			objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
				context.Background(), Options{AllNamespaces: true},
			)
			if err != nil {
				t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
			}
			if hasWarn := len(warnings) > 0; hasWarn != tc.wantWarning {
				t.Fatalf("warnings = %v (hasWarn=%v), wantWarning=%v", warnings, hasWarn, tc.wantWarning)
			}
			if objects.CollectionComplete == tc.wantWarning {
				t.Fatalf("CollectionComplete = %v, want %v", objects.CollectionComplete, !tc.wantWarning)
			}
		})
	}
}

func TestCollectExposureObjectsDetectsPrivateNodes(t *testing.T) {
	privateNode := func(name, ip string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			},
		}
	}
	publicNode := func(name, internalIP, externalIP string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{
					{Type: corev1.NodeInternalIP, Address: internalIP},
					{Type: corev1.NodeExternalIP, Address: externalIP},
				},
			},
		}
	}

	for _, tc := range []struct {
		name             string
		nodes            []runtime.Object
		forbidNodes      bool
		wantNodesPrivate bool
	}{
		{
			name:             "all nodes private",
			nodes:            []runtime.Object{privateNode("n1", "10.0.0.1"), privateNode("n2", "135.1.0.2")},
			wantNodesPrivate: true,
		},
		{
			name:             "any node with ExternalIP is not private",
			nodes:            []runtime.Object{privateNode("n1", "10.0.0.1"), publicNode("n2", "10.0.0.2", "34.1.2.3")},
			wantNodesPrivate: false,
		},
		{
			name:             "no nodes observed is not proven private",
			wantNodesPrivate: false,
		},
		{
			name:             "forbidden nodes list leaves NodesPrivate false without breaking CollectionComplete",
			forbidNodes:      true,
			wantNodesPrivate: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(tc.nodes...)
			if tc.forbidNodes {
				client.PrependReactor("list", "nodes", func(action clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(action.GetResource().GroupResource(), "", nil)
				})
			}
			dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), exposureListKinds())
			objects, warnings, err := (&Collector{Client: client, Dynamic: dynamicClient}).CollectExposureObjectsWithWarnings(
				context.Background(), Options{AllNamespaces: true},
			)
			if err != nil {
				t.Fatalf("CollectExposureObjectsWithWarnings() error = %v", err)
			}
			if len(warnings) != 0 {
				t.Fatalf("warnings = %v, want none", warnings)
			}
			if !objects.CollectionComplete {
				t.Fatal("CollectionComplete = false, want true")
			}
			if objects.NodesPrivate != tc.wantNodesPrivate {
				t.Fatalf("NodesPrivate = %v, want %v", objects.NodesPrivate, tc.wantNodesPrivate)
			}
		})
	}
}
