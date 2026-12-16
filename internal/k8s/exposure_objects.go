package k8s

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/stackArmor/trivy-plugin-vdr/internal/exposure"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
)

type exposureResource struct {
	gvr        schema.GroupVersionResource
	namespaced bool
	// fallbackVersions are tried in order when gvr.Version is not served.
	// Gateway API v1.6 serves TCPRoute, TLSRoute, and UDPRoute only at v1 in
	// the Standard channel; older and Experimental installs still serve the
	// alpha versions.
	fallbackVersions []string
}

var exposureResources = []exposureResource{
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}, namespaced: true, fallbackVersions: []string{"v1beta1"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}, namespaced: true, fallbackVersions: []string{"v1beta1"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}, namespaced: true, fallbackVersions: []string{"v1alpha2"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "tcproutes"}, namespaced: true, fallbackVersions: []string{"v1alpha2"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "tlsroutes"}, namespaced: true, fallbackVersions: []string{"v1alpha3", "v1alpha2"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "udproutes"}, namespaced: true, fallbackVersions: []string{"v1alpha2"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "referencegrants"}, namespaced: true, fallbackVersions: []string{"v1", "v1alpha2"}},
	{gvr: schema.GroupVersionResource{Group: "networking.gke.io", Version: "v1", Resource: "gcpbackendpolicies"}, namespaced: true},
	{gvr: schema.GroupVersionResource{Group: "cloud.google.com", Version: "v1", Resource: "backendconfigs"}, namespaced: true, fallbackVersions: []string{"v1beta1"}},
	{gvr: schema.GroupVersionResource{Group: "elbv2.k8s.aws", Version: "v1beta1", Resource: "ingressclassparams"}, namespaced: false},
	{gvr: schema.GroupVersionResource{Group: "gateway.k8s.aws", Version: "v1", Resource: "loadbalancerconfigurations"}, namespaced: true, fallbackVersions: []string{"v1beta1"}},
	{gvr: schema.GroupVersionResource{Group: "gateway.k8s.aws", Version: "v1", Resource: "targetgroupconfigurations"}, namespaced: true, fallbackVersions: []string{"v1beta1"}},
}

func (c *Collector) CollectExposureObjects(ctx context.Context, opts Options) (exposure.Objects, error) {
	objects, _, err := c.CollectExposureObjectsWithWarnings(ctx, opts)
	return objects, err
}

func (c *Collector) CollectExposureObjectsWithWarnings(ctx context.Context, opts Options) (exposure.Objects, []string, error) {
	if c == nil || c.Client == nil {
		return exposure.Objects{}, nil, nil
	}
	namespaces, err := namespacesForCollection(opts)
	if err != nil {
		return exposure.Objects{}, nil, err
	}

	objects := exposure.Objects{}
	var warnings []string
	ingressesComplete := true
	for _, namespace := range namespaces {
		services, err := c.Client.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return exposure.Objects{}, nil, ctxErr
			}
			warnings = append(warnings, fmt.Sprintf("exposure analysis skipped Services in namespace %q: %s", namespace, describeAPIError(err)))
		} else {
			for _, svc := range services.Items {
				if isExcludedNamespace(svc.Namespace, opts.ExcludeNamespaces) {
					continue
				}
				objects.Services = append(objects.Services, svc)
			}
		}

		ingresses, err := c.Client.NetworkingV1().Ingresses(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return exposure.Objects{}, nil, ctxErr
			}
			ingressesComplete = false
			warnings = append(warnings, fmt.Sprintf("exposure analysis skipped Ingresses in namespace %q: %s", namespace, describeAPIError(err)))
		} else {
			for _, ing := range ingresses.Items {
				if isExcludedNamespace(ing.Namespace, opts.ExcludeNamespaces) {
					continue
				}
				objects.Ingresses = append(objects.Ingresses, ing)
			}
		}
	}

	ingressClassesComplete := true
	classes, err := c.Client.NetworkingV1().IngressClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return exposure.Objects{}, nil, ctxErr
		}
		ingressClassesComplete = false
		warnings = append(warnings, fmt.Sprintf("exposure analysis skipped IngressClasses: %s", describeAPIError(err)))
	} else {
		objects.IngressClasses = append([]networkingv1.IngressClass(nil), classes.Items...)
	}

	if c.Dynamic == nil {
		return objects, warnings, nil
	}
	unstructuredObjects, dynamicWarnings, ignoredRouteWarnings, ignoredOptionalWarnings := c.collectUnstructuredExposureObjects(
		ctx, namespaces, opts, objects.Ingresses, objects.IngressClasses, ingressesComplete, ingressClassesComplete,
	)
	warnings = append(warnings, dynamicWarnings...)
	objects.Unstructured = unstructuredObjects
	objects.IgnoredRouteWarnings = ignoredRouteWarnings
	objects.IgnoredOptionalWarnings = ignoredOptionalWarnings
	objects.NodesPrivate, objects.NodesPrivateReason = c.nodesArePrivate(ctx)
	// Scoped collection can miss cross-namespace routes. An absent optional
	// CRD is fine, but authorization/discovery warnings preclude negatives.
	objects.CollectionComplete = len(warnings) == 0 && ctx.Err() == nil && opts.AllNamespaces && len(opts.ExcludeNamespaces) == 0
	return objects, warnings, nil
}

// nodesArePrivate reports true only when cluster Nodes can be listed, at least
// one Node is observed, and no Node carries a NodeExternalIP address. Listing
// Nodes is optional and never produces an exposure warning or blocks
// CollectionComplete.
func (c *Collector) nodesArePrivate(ctx context.Context) (bool, string) {
	if c == nil || c.Client == nil {
		return false, ""
	}
	nodes, err := c.Client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, fmt.Sprintf("could not list Nodes (%s); hostNetwork/hostPort workloads remain unassessed", describeAPIError(err))
	}
	if nodes == nil || len(nodes.Items) == 0 {
		return false, "no Nodes observed; hostNetwork/hostPort workloads remain unassessed"
	}
	for _, node := range nodes.Items {
		for _, addr := range node.Status.Addresses {
			if addr.Type == corev1.NodeExternalIP && strings.TrimSpace(addr.Address) != "" {
				return false, fmt.Sprintf("Node %s reports NodeExternalIP; hostNetwork/hostPort workloads remain unassessed", node.Name)
			}
		}
	}
	return true, fmt.Sprintf("observed %d Node(s) with no NodeExternalIP addresses", len(nodes.Items))
}

// describeAPIError labels authentication and authorization failures so they
// stand out in build logs.
func describeAPIError(err error) string {
	switch {
	case apierrors.IsUnauthorized(err):
		return fmt.Sprintf("authentication failed (HTTP 401 Unauthorized): %v", err)
	case apierrors.IsForbidden(err):
		return fmt.Sprintf("permission denied (HTTP 403 Forbidden): %v", err)
	}
	return err.Error()
}

// gatewayRouteKinds maps Gateway API route resources to their kinds.
var gatewayRouteKinds = map[string]string{
	"httproutes": "HTTPRoute",
	"grpcroutes": "GRPCRoute",
	"tcproutes":  "TCPRoute",
	"tlsroutes":  "TLSRoute",
	"udproutes":  "UDPRoute",
}

// listenerProtocolRouteKinds lists the route kinds each standard Gateway
// listener protocol accepts.
var listenerProtocolRouteKinds = map[string][]string{
	"HTTP":  {"HTTPRoute", "GRPCRoute"},
	"HTTPS": {"HTTPRoute", "GRPCRoute"},
	"TLS":   {"TLSRoute"},
	"TCP":   {"TCPRoute"},
	"UDP":   {"UDPRoute"},
}

// conditionalOptionalResources are optional CRDs whose 403 Forbidden errors
// only matter when a collected Ingress, IngressClass, or Gateway can consume
// them (for example GKE BackendConfig/GCPBackendPolicy on an EKS cluster).
var conditionalOptionalResources = map[schema.GroupResource]bool{
	{Group: "networking.gke.io", Resource: "gcpbackendpolicies"}:       true,
	{Group: "cloud.google.com", Resource: "backendconfigs"}:            true,
	{Group: "elbv2.k8s.aws", Resource: "ingressclassparams"}:           true,
	{Group: "gateway.k8s.aws", Resource: "loadbalancerconfigurations"}: true,
	{Group: "gateway.k8s.aws", Resource: "targetgroupconfigurations"}:  true,
	{Group: "gateway.networking.k8s.io", Resource: "referencegrants"}:  true,
}

type apiDiscoveryIndex struct {
	client    discovery.DiscoveryInterface
	groups    map[string]map[string]bool
	resources map[string]map[string]bool // nil value means discovery failed for this GV
}

func newAPIDiscoveryIndex(client discovery.DiscoveryInterface) *apiDiscoveryIndex {
	if client == nil {
		return nil
	}
	groupList, err := client.ServerGroups()
	if err != nil || groupList == nil || len(groupList.Groups) == 0 {
		return nil
	}
	groups := make(map[string]map[string]bool, len(groupList.Groups))
	for _, g := range groupList.Groups {
		versions := groups[g.Name]
		if versions == nil {
			versions = map[string]bool{}
			groups[g.Name] = versions
		}
		for _, v := range g.Versions {
			versions[v.Version] = true
		}
	}
	return &apiDiscoveryIndex{
		client:    client,
		groups:    groups,
		resources: map[string]map[string]bool{},
	}
}

func (d *apiDiscoveryIndex) hasGroup(group string) bool {
	if d == nil {
		return false
	}
	_, ok := d.groups[group]
	return ok
}

func (d *apiDiscoveryIndex) hasAnyVersion(group string, versions []string) bool {
	if d == nil {
		return true
	}
	served := d.groups[group]
	for _, v := range versions {
		if served[v] {
			return true
		}
	}
	return false
}

func (d *apiDiscoveryIndex) servedVersions(group string) []string {
	if d == nil {
		return nil
	}
	served := d.groups[group]
	out := make([]string, 0, len(served))
	for v := range served {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// isServed reports whether discovery confirms gvr is served by the API server.
// When discovery is unavailable or fails for gvr's GroupVersion, it returns
// true (fail-safe) so the caller falls back to direct listing.
func (d *apiDiscoveryIndex) isServed(gvr schema.GroupVersionResource) bool {
	if d == nil {
		return true
	}
	versions, ok := d.groups[gvr.Group]
	if !ok || !versions[gvr.Version] {
		return false
	}
	gv := gvr.GroupVersion().String()
	resSet, cached := d.resources[gv]
	if !cached {
		list, err := d.client.ServerResourcesForGroupVersion(gv)
		if err != nil {
			if apierrors.IsNotFound(err) {
				resSet = map[string]bool{}
				d.resources[gv] = resSet
			} else {
				d.resources[gv] = nil
				return true
			}
		} else {
			resSet = map[string]bool{}
			if list != nil {
				for _, r := range list.APIResources {
					if !strings.Contains(r.Name, "/") {
						resSet[r.Name] = true
					}
				}
			}
			d.resources[gv] = resSet
		}
	}
	if resSet == nil {
		return true
	}
	return resSet[gvr.Resource]
}

func (c *Collector) collectUnstructuredExposureObjects(
	ctx context.Context,
	namespaces []string,
	opts Options,
	ingresses []networkingv1.Ingress,
	ingressClasses []networkingv1.IngressClass,
	ingressesComplete bool,
	ingressClassesComplete bool,
) ([]unstructured.Unstructured, []string, []string, []string) {
	var objects []unstructured.Unstructured
	var warnings []string
	disc := newAPIDiscoveryIndex(c.Client.Discovery())
	// A forbidden route list only matters when a Gateway listener could accept
	// that route kind; it is held back until the Gateways are known.
	forbiddenRoutes := map[string][]string{}
	// Cloud- and Gateway-dependent optional CRDs are likewise held back until
	// Gateways are collected so unused-cloud RBAC omissions do not block NIRV.
	forbiddenOptional := map[schema.GroupResource][]string{}
	gatewaysComplete := true
	for _, resource := range exposureResources {
		scopes := []string{""}
		if resource.namespaced {
			scopes = namespaces
		}
		// The first served version sticks for the remaining namespaces; a
		// resource served at no version is an absent optional CRD unless the
		// API group itself is served only at unsupported versions.
		supportedVersions := append([]string{resource.gvr.Version}, resource.fallbackVersions...)
		if disc != nil && disc.hasGroup(resource.gvr.Group) && !disc.hasAnyVersion(resource.gvr.Group, supportedVersions) {
			if resource.gvr.Resource == "gateways" {
				gatewaysComplete = false
			}
			warnings = append(warnings, fmt.Sprintf(
				"exposure analysis skipped resource %s/%s: API group %s is served by cluster at versions [%s] but none of the supported versions [%s] are served",
				resource.gvr.Group, resource.gvr.Resource, resource.gvr.Group,
				strings.Join(disc.servedVersions(resource.gvr.Group), ", "),
				strings.Join(supportedVersions, ", "),
			))
			continue
		}
		versions := supportedVersions
		for _, namespace := range scopes {
			for len(versions) > 0 {
				gvr := resource.gvr
				gvr.Version = versions[0]
				if !disc.isServed(gvr) {
					versions = versions[1:]
					continue
				}
				items, served, err := listUnstructured(ctx, c.Dynamic, gvr, namespace, opts)
				if !served {
					versions = versions[1:]
					continue
				}
				if err != nil {
					warning := fmt.Sprintf("exposure analysis skipped optional resource %s in namespace %q: %s", gvr.String(), namespace, describeAPIError(err))
					gr := resource.gvr.GroupResource()
					if kind, isRoute := gatewayRouteKinds[resource.gvr.Resource]; isRoute && apierrors.IsForbidden(err) {
						forbiddenRoutes[kind] = append(forbiddenRoutes[kind], warning)
					} else if conditionalOptionalResources[gr] && apierrors.IsForbidden(err) {
						forbiddenOptional[gr] = append(forbiddenOptional[gr], warning)
					} else {
						if resource.gvr.Resource == "gateways" {
							gatewaysComplete = false
						}
						warnings = append(warnings, warning)
					}
				}
				objects = append(objects, items...)
				break
			}
			if len(versions) == 0 {
				break
			}
		}
	}

	var ignoredRoutes []string
	accepted := acceptedRouteKinds(objects)
	for _, kind := range []string{"HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute"} {
		if !gatewaysComplete || accepted[kind] {
			warnings = append(warnings, forbiddenRoutes[kind]...)
		} else {
			ignoredRoutes = append(ignoredRoutes, forbiddenRoutes[kind]...)
		}
	}

	var ignoredOptional []string
	for _, resource := range exposureResources {
		gr := resource.gvr.GroupResource()
		held := forbiddenOptional[gr]
		if len(held) == 0 {
			continue
		}
		if optionalResourceRelevant(gr, ingresses, ingressClasses, objects, ingressesComplete, ingressClassesComplete, gatewaysComplete) {
			warnings = append(warnings, held...)
		} else {
			ignoredOptional = append(ignoredOptional, held...)
		}
	}
	return objects, warnings, ignoredRoutes, ignoredOptional
}

func optionalResourceRelevant(
	gr schema.GroupResource,
	ingresses []networkingv1.Ingress,
	ingressClasses []networkingv1.IngressClass,
	objects []unstructured.Unstructured,
	ingressesComplete bool,
	ingressClassesComplete bool,
	gatewaysComplete bool,
) bool {
	switch gr {
	case schema.GroupResource{Group: "networking.gke.io", Resource: "gcpbackendpolicies"}:
		return !gatewaysComplete || hasGKEPublicGateway(objects)
	case schema.GroupResource{Group: "cloud.google.com", Resource: "backendconfigs"}:
		return !ingressesComplete || hasGKEPublicIngress(ingresses)
	case schema.GroupResource{Group: "elbv2.k8s.aws", Resource: "ingressclassparams"}:
		return !ingressesComplete || !ingressClassesComplete || hasAWSALBIngress(ingresses, ingressClasses)
	case schema.GroupResource{Group: "gateway.k8s.aws", Resource: "loadbalancerconfigurations"},
		schema.GroupResource{Group: "gateway.k8s.aws", Resource: "targetgroupconfigurations"}:
		return !gatewaysComplete || hasPotentiallyAWSGateway(objects)
	case schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "referencegrants"}:
		return !gatewaysComplete || hasGatewayObjects(objects)
	default:
		return true
	}
}

func hasGKEPublicIngress(ingresses []networkingv1.Ingress) bool {
	for _, ing := range ingresses {
		className := ing.Annotations["kubernetes.io/ingress.class"]
		if ing.Spec.IngressClassName != nil {
			className = *ing.Spec.IngressClassName
		}
		if className == "gce" {
			return true
		}
	}
	return false
}

func hasAWSALBIngress(ingresses []networkingv1.Ingress, ingressClasses []networkingv1.IngressClass) bool {
	for _, ing := range ingresses {
		className := ing.Annotations["kubernetes.io/ingress.class"]
		if ing.Spec.IngressClassName != nil {
			className = *ing.Spec.IngressClassName
		}
		if className == "alb" {
			return true
		}
	}
	for _, class := range ingressClasses {
		if class.Spec.Controller == "ingress.k8s.aws/alb" || class.Spec.Controller == "eks.amazonaws.com/alb" {
			return true
		}
	}
	return false
}

func hasGatewayObjects(objects []unstructured.Unstructured) bool {
	for _, obj := range objects {
		if obj.GetKind() == "Gateway" && strings.HasPrefix(obj.GetAPIVersion(), "gateway.networking.k8s.io/") {
			return true
		}
	}
	return false
}

func hasGKEPublicGateway(objects []unstructured.Unstructured) bool {
	for _, obj := range objects {
		if obj.GetKind() != "Gateway" || !strings.HasPrefix(obj.GetAPIVersion(), "gateway.networking.k8s.io/") {
			continue
		}
		className, _, _ := unstructured.NestedString(obj.Object, "spec", "gatewayClassName")
		switch className {
		case "gke-l7-global-external-managed", "gke-l7-regional-external-managed", "gke-l7-gxlb", "gke-l7-gxlb-mc":
			return true
		}
	}
	return false
}

func hasPotentiallyAWSGateway(objects []unstructured.Unstructured) bool {
	for _, obj := range objects {
		if obj.GetKind() != "Gateway" || !strings.HasPrefix(obj.GetAPIVersion(), "gateway.networking.k8s.io/") {
			continue
		}
		paramGroup, _, _ := unstructured.NestedString(obj.Object, "spec", "infrastructure", "parametersRef", "group")
		if paramGroup == "gateway.k8s.aws" {
			return true
		}
		className, _, _ := unstructured.NestedString(obj.Object, "spec", "gatewayClassName")
		switch className {
		case "gke-l7-global-external-managed", "gke-l7-regional-external-managed", "gke-l7-gxlb", "gke-l7-gxlb-mc", "gke-l7-rilb", "gke-l7-rilb-mc":
			continue
		default:
			return true
		}
	}
	return false
}

// acceptedRouteKinds returns the route kinds any collected Gateway listener can
// accept, from its protocol and any explicit allowedRoutes kinds. A listener
// with a non-standard protocol is assumed to accept every route kind.
func acceptedRouteKinds(objects []unstructured.Unstructured) map[string]bool {
	accepted := map[string]bool{}
	for _, object := range objects {
		if object.GetKind() != "Gateway" || !strings.HasPrefix(object.GetAPIVersion(), "gateway.networking.k8s.io/") {
			continue
		}
		listeners, _, _ := unstructured.NestedSlice(object.Object, "spec", "listeners")
		for _, raw := range listeners {
			listener, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			protocol, _, _ := unstructured.NestedString(listener, "protocol")
			kinds, standard := listenerProtocolRouteKinds[strings.ToUpper(protocol)]
			if !standard {
				for _, kind := range gatewayRouteKinds {
					accepted[kind] = true
				}
				continue
			}
			for _, kind := range kinds {
				accepted[kind] = true
			}
			allowed, _, _ := unstructured.NestedSlice(listener, "allowedRoutes", "kinds")
			for _, rawKind := range allowed {
				if entry, ok := rawKind.(map[string]any); ok {
					if kind, _, _ := unstructured.NestedString(entry, "kind"); kind != "" {
						accepted[kind] = true
					}
				}
			}
		}
	}
	return accepted
}

// listUnstructured reports served=false when the API server does not serve the
// resource at gvr's version.
func listUnstructured(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, namespace string, opts Options) ([]unstructured.Unstructured, bool, error) {
	var resource dynamic.ResourceInterface
	if namespace == "" {
		resource = client.Resource(gvr)
	} else {
		resource = client.Resource(gvr).Namespace(namespace)
	}
	list, err := resource.List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, true, err
	}
	var filtered []unstructured.Unstructured
	for _, item := range list.Items {
		if isExcludedNamespace(item.GetNamespace(), opts.ExcludeNamespaces) {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered, true, nil
}
