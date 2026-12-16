package exposure

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type Objects struct {
	// CollectionComplete requires successful cluster-wide discovery of all
	// supported route families. Partial or skipped discovery proves no negative.
	CollectionComplete bool
	// NodesPrivate is true when cluster-wide Node discovery observed at least
	// one Node and no Node reported a NodeExternalIP address. When
	// CollectionComplete is also true, hostNetwork/hostPort workloads without
	// external routes can be assessed as not internet-reachable.
	NodesPrivate bool
	// NodesPrivateReason records why NodesPrivate was set or left false, for
	// diagnostic logging.
	NodesPrivateReason string
	// IgnoredRouteWarnings are route-listing failures that cannot affect
	// exposure because no collected Gateway listener accepts that route kind.
	// They do not count against CollectionComplete.
	IgnoredRouteWarnings []string
	// IgnoredOptionalWarnings are optional CRD listing failures that cannot
	// affect exposure because no collected Ingress, IngressClass, or Gateway
	// can consume that CRD. They do not count against CollectionComplete.
	IgnoredOptionalWarnings []string
	Services                []corev1.Service
	Ingresses               []networkingv1.Ingress
	IngressClasses          []networkingv1.IngressClass
	Unstructured            []unstructured.Unstructured
	// InternetAccessible*Classes and NotInternetAccessible*Classes are class
	// names an operator declared reachable or not-reachable in the cluster
	// ConfigMap. Negative lists override positive lists and built-in class
	// detection; an explicit IngressClass label remains more specific. See
	// ClassOverridesFromConfigMap.
	InternetAccessibleIngressClasses    []string
	InternetAccessibleGatewayClasses    []string
	NotInternetAccessibleIngressClasses []string
	NotInternetAccessibleGatewayClasses []string
	NotInternetAccessibleServices       []string
}

type AnalyzeOptions struct {
	// Declared evaluates the intended topology in rendered manifests. It allows
	// public Ingress and LoadBalancer Service declarations without requiring the
	// runtime status addresses that a live-cluster observation requires.
	Declared bool
}

type serviceExposure struct {
	serviceNamespace string
	serviceName      string
	exposure         model.Exposure
}

type serviceKey struct {
	namespace string
	name      string
}

type ingressServiceRef struct {
	name       string
	portName   string
	portNumber int32
}

type routeReachability int

const (
	routeUnknown routeReachability = iota
	routePublic
	routeInternal
)

type standaloneNEGInfo struct {
	ports          []int32
	hasInvalidPort bool
}

type routeAnalysis struct {
	exposures                []serviceExposure
	internalCandidates       []serviceExposure
	serviceNegativeOverrides map[serviceKey]serviceExposure
	unresolved               map[serviceKey]bool
	activeBypasses           map[serviceKey]bool
	standaloneNEGServices    map[serviceKey]standaloneNEGInfo
}

func (a *routeAnalysis) markUnresolved(key serviceKey) {
	if a.unresolved == nil {
		a.unresolved = map[serviceKey]bool{}
	}
	a.unresolved[key] = true
}

func (a *routeAnalysis) markActiveBypass(key serviceKey) {
	if a.activeBypasses == nil {
		a.activeBypasses = map[serviceKey]bool{}
	}
	a.activeBypasses[key] = true
}

func (a *routeAnalysis) markStandaloneNEG(key serviceKey, info standaloneNEGInfo) {
	if a.standaloneNEGServices == nil {
		a.standaloneNEGServices = map[serviceKey]standaloneNEGInfo{}
	}
	existing := a.standaloneNEGServices[key]
	existing.ports = append(existing.ports, info.ports...)
	existing.hasInvalidPort = existing.hasInvalidPort || info.hasInvalidPort
	a.standaloneNEGServices[key] = existing
}

func (a *routeAnalysis) merge(other routeAnalysis) {
	a.exposures = append(a.exposures, other.exposures...)
	a.internalCandidates = append(a.internalCandidates, other.internalCandidates...)
	for key, ex := range other.serviceNegativeOverrides {
		if a.serviceNegativeOverrides == nil {
			a.serviceNegativeOverrides = map[serviceKey]serviceExposure{}
		}
		a.serviceNegativeOverrides[key] = ex
	}
	for key := range other.unresolved {
		a.markUnresolved(key)
	}
	for key := range other.activeBypasses {
		a.markActiveBypass(key)
	}
	for key, info := range other.standaloneNEGServices {
		a.markStandaloneNEG(key, info)
	}
}

type gatewayInfo struct {
	className                   string
	provider                    string
	reachability                routeReachability
	basis                       string
	forcedNotInternetAccessible bool
	evidence                    []string
}

type awsGatewayLBInfo struct {
	reachability routeReachability
	explicit     bool
	evidence     string
	wafPolicy    *model.SecurityPolicy
}

type routeProtocolInfo struct {
	FrontendProtocol       string
	BackendProtocol        string
	BackendProtocolVersion string
	BackendTLS             bool
	TLSPassthrough         bool
	ALPN                   []string
	ALPNPolicy             string
}

type protectionInfo struct {
	protection model.AccessProtection
	evidence   string
}

// Analyze returns resource/container-level exposure for inventory workloads selected by Services.
func Analyze(inventory *model.Inventory, objects Objects) map[model.ResourceRef]model.Exposure {
	return AnalyzeWithOptions(inventory, objects, AnalyzeOptions{})
}

// AnalyzeWithOptions returns resource/container-level exposure. Declared mode
// is used only for rendered Helm charts and marks every result so consumers can
// distinguish deployment intent from observed runtime state.
func AnalyzeWithOptions(inventory *model.Inventory, objects Objects, opts AnalyzeOptions) map[model.ResourceRef]model.Exposure {
	if inventory == nil {
		return map[model.ResourceRef]model.Exposure{}
	}

	serviceIndex := indexServices(objects.Services)
	workloadsByService := selectWorkloadsByService(inventory, serviceIndex)
	gcpBackendPolicies := indexGCPBackendPolicies(objects.Unstructured)
	backendConfigs := indexBackendConfigs(objects.Unstructured)
	ingressClasses := indexIngressClasses(objects.IngressClasses)
	ingressClassParams := indexIngressClassParams(objects.Unstructured)
	ingressClassOverrides := stringSet(objects.InternetAccessibleIngressClasses)
	effectiveNotIngress, _ := positiveWinsClassConflicts(
		"IngressClass", ConfigKeyInternetAccessibleIngressClasses,
		ConfigKeyNotInternetAccessibleIngressClasses,
		objects.InternetAccessibleIngressClasses, objects.NotInternetAccessibleIngressClasses)
	negativeIngressClassOverrides := stringSet(effectiveNotIngress)
	gatewayClassOverrides := stringSet(objects.InternetAccessibleGatewayClasses)
	effectiveNotGateway, _ := positiveWinsClassConflicts(
		"GatewayClass", ConfigKeyInternetAccessibleGatewayClasses,
		ConfigKeyNotInternetAccessibleGatewayClasses,
		objects.InternetAccessibleGatewayClasses, objects.NotInternetAccessibleGatewayClasses)
	negativeGatewayClassOverrides := stringSet(effectiveNotGateway)
	negativeServiceOverrides := stringSet(objects.NotInternetAccessibleServices)
	gateways := indexGateways(objects.Unstructured, gatewayClassOverrides, negativeGatewayClassOverrides)
	awsGatewayLBs := indexAWSGatewayLoadBalancers(objects.Unstructured)
	awsTargetGroups := indexAWSTargetGroupConfigurations(objects.Unstructured)
	backendTLSPolicies := indexBackendTLSPolicies(objects.Unstructured)
	referenceGrants := indexReferenceGrants(objects.Unstructured)

	analysis := routeAnalysis{}
	analysis.merge(analyzeIngresses(objects.Ingresses, serviceIndex, ingressClasses, ingressClassParams, ingressClassOverrides, negativeIngressClassOverrides, backendConfigs, opts.Declared))
	analysis.merge(analyzeGatewayRoutes(objects.Unstructured, serviceIndex, gateways, awsGatewayLBs, awsTargetGroups, gcpBackendPolicies, backendTLSPolicies, referenceGrants))
	analysis.merge(analyzeServiceExposure(objects.Services, opts.Declared, negativeServiceOverrides))

	result := map[model.ResourceRef]model.Exposure{}
	workloadExposures := map[model.ResourceRef]model.Exposure{}
	workloadsByRef := map[model.ResourceRef]model.ResourceInventory{}
	for _, item := range analysis.exposures {
		key := serviceKey{namespace: item.serviceNamespace, name: item.serviceName}
		for _, workload := range workloadsByService[key] {
			workloadsByRef[workload.Resource] = workload
			mergeExposure(workloadExposures, workload.Resource, item.exposure)
		}
	}
	coveredGKEPorts := coveredGKENEGPorts(analysis)
	uncoveredNEGServices := map[serviceKey]bool{}
	for key, negInfo := range analysis.standaloneNEGServices {
		if standaloneNEGHasUncoveredPort(negInfo, coveredGKEPorts[key]) {
			uncoveredNEGServices[key] = true
		}
	}
	activeBypassWorkloads := map[model.ResourceRef]bool{}
	for key := range analysis.activeBypasses {
		for _, workload := range workloadsByService[key] {
			activeBypassWorkloads[workload.Resource] = true
		}
	}
	for key := range uncoveredNEGServices {
		for _, workload := range workloadsByService[key] {
			activeBypassWorkloads[workload.Resource] = true
		}
	}
	for ref, workloadEx := range workloadExposures {
		workload := workloadsByRef[ref]
		if activeBypassWorkloads[ref] || (workload.DirectNodeAccess && !objects.NodesPrivate) {
			workloadEx.Protection = stripSecurityPolicy(workloadEx.Protection)
		}
		applyWorkloadExposure(result, workload, workloadEx)
	}
	if opts.Declared {
		for ref, item := range result {
			item.AssessmentBasis = "declared"
			item.Evidence = appendUnique(item.Evidence, "Exposure evaluated from rendered Helm configuration; deployment intent is declared, but load-balancer provisioning and runtime status were not observed.")
			result[ref] = item
		}
	}
	if objects.CollectionComplete && !opts.Declared {
		unresolvedWorkloads := map[model.ResourceRef]bool{}
		for key := range analysis.unresolved {
			for _, workload := range workloadsByService[key] {
				unresolvedWorkloads[workload.Resource] = true
			}
		}
		for key := range uncoveredNEGServices {
			for _, workload := range workloadsByService[key] {
				unresolvedWorkloads[workload.Resource] = true
			}
		}
		overriddenWorkloads := map[model.ResourceRef]bool{}
		for key := range analysis.serviceNegativeOverrides {
			for _, workload := range workloadsByService[key] {
				overriddenWorkloads[workload.Resource] = true
			}
		}
		internalByWorkload := map[model.ResourceRef]model.Exposure{}
		for _, item := range analysis.internalCandidates {
			key := serviceKey{namespace: item.serviceNamespace, name: item.serviceName}
			for _, workload := range workloadsByService[key] {
				if (workload.DirectNodeAccess && !objects.NodesPrivate) || unresolvedWorkloads[workload.Resource] || !negativeAssessedWorkloadKind(workload.Resource.Kind) {
					continue
				}
				mergeInternalCandidate(internalByWorkload, workload.Resource, item.exposure)
			}
		}
		for _, workload := range inventory.Resources {
			if !negativeAssessedWorkloadKind(workload.Resource.Kind) {
				continue
			}
			// If a workload carries a NotInternetAccessibleServices suppression
			// alongside an unresolved route (or hostNetwork on non-private nodes),
			// keep it explicitly unassessed rather than claiming assessed "no".
			if overriddenWorkloads[workload.Resource] && (unresolvedWorkloads[workload.Resource] || (workload.DirectNodeAccess && !objects.NodesPrivate)) {
				for _, image := range workload.Images {
					ref := containerResourceRef(workload.Resource, image)
					if existing, ok := result[ref]; ok && !existing.InternetAccessible && existing.AssessmentStatus == "" && existing.RouteKind == "Service" {
						existing.AssessmentStatus = "unassessed"
						result[ref] = existing
					}
				}
				continue
			}
			if (workload.DirectNodeAccess && !objects.NodesPrivate) || unresolvedWorkloads[workload.Resource] {
				continue
			}
			internalEx, hasInternal := internalByWorkload[workload.Resource]
			if hasInternal && workload.DirectNodeAccess {
				internalEx.Evidence = appendUnique(internalEx.Evidence, "No Node reports a NodeExternalIP address; hostNetwork/hostPort access is not directly internet-reachable.")
			}
			for _, image := range workload.Images {
				ref := containerResourceRef(workload.Resource, image)
				if existing, assessed := result[ref]; assessed {
					// Promote unstamped NotInternetAccessibleServices suppressions
					// to assessed/attested now that complete discovery confirmed no
					// unresolved routes target this workload.
					if overriddenWorkloads[workload.Resource] && !existing.InternetAccessible && existing.AssessmentStatus == "" && existing.RouteKind == "Service" {
						existing.AssessmentStatus = "assessed"
						existing.AssessmentBasis = "attested"
						if workload.DirectNodeAccess {
							existing.Evidence = appendUnique(existing.Evidence, "No Node reports a NodeExternalIP address; hostNetwork/hostPort access is not directly internet-reachable.")
						}
						result[ref] = existing
					}
					continue
				}
				if hasInternal {
					ex := cloneExposure(internalEx)
					if image.ContainerType == "initContainer" && image.RestartPolicy != "Always" {
						ex.Evidence = appendUnique(ex.Evidence,
							fmt.Sprintf("init container %s/%s/%s is not internet accessible because restartPolicy is not Always", workload.Resource.Namespace, workload.Resource.Name, image.Name))
					}
					result[ref] = ex
					continue
				}
				evidence := "Completed cluster-wide Kubernetes exposure discovery: no supported external Ingress, Gateway route, or LoadBalancer Service targets this workload."
				if workload.DirectNodeAccess {
					evidence = "Completed cluster-wide Kubernetes exposure discovery: no supported external Ingress, Gateway route, or LoadBalancer Service targets this workload, and no Node reports a NodeExternalIP address."
				}
				result[ref] = model.Exposure{
					InternetAccessible: false,
					AssessmentStatus:   "assessed",
					AssessmentBasis:    "observed",
					Provider:           "kubernetes",
					Evidence:           []string{evidence},
				}
			}
		}
	}
	return result
}

func containerResourceRef(base model.ResourceRef, image model.ContainerImage) model.ResourceRef {
	ref := base
	ref.ContainerName = image.Name
	ref.ContainerType = image.ContainerType
	ref.RestartPolicy = image.RestartPolicy
	return ref
}

func negativeAssessedWorkloadKind(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob":
		return true
	default:
		return false
	}
}

func mergeInternalCandidate(index map[model.ResourceRef]model.Exposure, ref model.ResourceRef, candidate model.Exposure) {
	existing, ok := index[ref]
	if !ok {
		index[ref] = cloneExposure(candidate)
		return
	}
	if candidate.AssessmentBasis == "attested" {
		existing.AssessmentBasis = "attested"
	}
	seenRoutes := map[string]struct{}{}
	for _, r := range existing.Routes {
		seenRoutes[routeMetadataDedupKey(r)] = struct{}{}
	}
	for _, r := range candidate.Routes {
		key := routeMetadataDedupKey(r)
		if _, dup := seenRoutes[key]; dup {
			continue
		}
		seenRoutes[key] = struct{}{}
		existing.Routes = append(existing.Routes, r)
	}
	for _, ev := range candidate.Evidence {
		existing.Evidence = appendUnique(existing.Evidence, ev)
	}
	index[ref] = existing
}

func routeMetadataDedupKey(r model.RouteMetadata) string {
	var paths []string
	for _, p := range r.Paths {
		paths = append(paths, p.Type+":"+p.Value)
	}
	return fmt.Sprintf(
		"%s/%s/%s->%s/%s:%d|%s|%s|%s|%t|%t|%s|%s|%s",
		r.Kind, r.Namespace, r.Name, r.BackendNamespace, r.BackendService, r.BackendServicePort,
		r.BackendServicePortName, r.BackendProtocol, r.BackendProtocolVersion,
		r.BackendTLS, r.TLSPassthrough, strings.Join(r.ALPN, ","),
		strings.Join(r.Hostnames, ","), strings.Join(paths, ","),
	)
}

func indexServices(services []corev1.Service) map[serviceKey]corev1.Service {
	index := make(map[serviceKey]corev1.Service, len(services))
	for _, service := range services {
		index[serviceKey{namespace: service.Namespace, name: service.Name}] = service
	}
	return index
}

func selectWorkloadsByService(inventory *model.Inventory, services map[serviceKey]corev1.Service) map[serviceKey][]model.ResourceInventory {
	selected := map[serviceKey][]model.ResourceInventory{}
	for key, service := range services {
		if len(service.Spec.Selector) == 0 {
			continue
		}
		for _, resource := range inventory.Resources {
			if resource.Resource.Namespace != key.namespace {
				continue
			}
			if !serviceSelectableWorkloadKind(resource.Resource.Kind) {
				continue
			}
			labels := resource.Labels
			if resource.PodLabels != nil {
				labels = resource.PodLabels
			}
			if labelsMatchSelector(labels, service.Spec.Selector) {
				selected[key] = append(selected[key], resource)
			}
		}
		sort.Slice(selected[key], func(i, j int) bool {
			return resourceSortKey(selected[key][i].Resource) < resourceSortKey(selected[key][j].Resource)
		})
	}
	return selected
}

// serviceSelectableWorkloadKind limits stable Service-backed exposure to pod
// and serving-controller inventories. Batch controllers are not treated as
// public services even when their metadata or ephemeral pod labels collide with
// a Service selector.
func serviceSelectableWorkloadKind(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet":
		return true
	default:
		return false
	}
}

func labelsMatchSelector(labels, selector map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	for key, value := range selector {
		if labels[key] != value {
			return false
		}
	}
	return true
}

func analyzeIngresses(
	ingresses []networkingv1.Ingress,
	services map[serviceKey]corev1.Service,
	classes map[string]networkingv1.IngressClass,
	classParams map[string]ingressClassParamsInfo,
	classOverrides map[string]struct{},
	negativeClassOverrides map[string]struct{},
	backendConfigs map[serviceKey]protectionInfo,
	declared bool,
) routeAnalysis {
	out := routeAnalysis{}
	for _, ingress := range ingresses {
		refs := ingressServiceRefs(ingress)
		// An ingress with no provisioned load balancer is not actually serving
		// traffic, so it does not expose anything. Skipping it also means that
		// when a Gateway and an unprovisioned Ingress both target a service, the
		// Gateway's exposure is the one that applies. A still-provisioning
		// ingress cannot prove absence either, so mark its backends unresolved.
		if !declared && !ingressHasLoadBalancer(ingress) {
			for _, serviceRef := range refs {
				out.markUnresolved(serviceKey{namespace: ingress.Namespace, name: serviceRef.name})
			}
			continue
		}
		provider, reachability, basis, evidence := classifyIngress(ingress, classes, classParams, classOverrides, negativeClassOverrides)
		for _, serviceRef := range refs {
			key := serviceKey{namespace: ingress.Namespace, name: serviceRef.name}
			if _, ok := services[key]; !ok {
				continue
			}
			switch reachability {
			case routePublic:
				exposure := model.Exposure{
					InternetAccessible: true,
					Provider:           provider,
					RouteKind:          "Ingress",
					RouteName:          ingress.Name,
					Routes:             []model.RouteMetadata{ingressRouteMetadata(ingress, services[key], serviceRef, provider, classes)},
					Evidence:           append([]string(nil), evidence...),
				}
				if provider == "gke" {
					if protection, ok := backendConfigProtection(services[key], serviceRef, backendConfigs); ok {
						if protection.protection.Enabled {
							exposure.InternetAccessible = false
						}
						exposure.Protection = copyProtection(protection.protection)
						exposure.Evidence = append(exposure.Evidence, protection.evidence)
					}
				}
				if provider == "aws" {
					if protection, ok := awsALBProtection(ingress, services[key], classes, classParams); ok {
						if protection.protection.Enabled {
							exposure.InternetAccessible = false
						}
						exposure.Protection = copyProtection(protection.protection)
						exposure.Evidence = append(exposure.Evidence, protection.evidence)
					}
				}
				out.exposures = append(out.exposures, serviceExposure{serviceNamespace: key.namespace, serviceName: key.name, exposure: exposure})
			case routeInternal:
				out.internalCandidates = append(out.internalCandidates, serviceExposure{
					serviceNamespace: key.namespace,
					serviceName:      key.name,
					exposure: model.Exposure{
						InternetAccessible: false,
						AssessmentStatus:   "assessed",
						AssessmentBasis:    basis,
						Provider:           provider,
						RouteKind:          "Ingress",
						RouteName:          ingress.Name,
						Routes:             []model.RouteMetadata{ingressRouteMetadata(ingress, services[key], serviceRef, provider, classes)},
						Evidence:           append([]string(nil), evidence...),
					},
				})
			default:
				out.markUnresolved(key)
				out.markActiveBypass(key)
			}
		}
	}
	return out
}

// ingressHasLoadBalancer reports whether the ingress has a load balancer address
// assigned in its status (an IP or hostname), i.e. it is actually provisioned.
func ingressHasLoadBalancer(ingress networkingv1.Ingress) bool {
	for _, lb := range ingress.Status.LoadBalancer.Ingress {
		if lb.IP != "" || lb.Hostname != "" {
			return true
		}
	}
	return false
}

func classifyIngress(ingress networkingv1.Ingress, classes map[string]networkingv1.IngressClass, classParams map[string]ingressClassParamsInfo, classOverrides, negativeClassOverrides map[string]struct{}) (string, routeReachability, string, []string) {
	className := ingressClassName(ingress)
	// Evaluate built-in observed classification first so operator negative
	// attestations can record an explicit conflict note when they override an
	// observed public class/scheme.
	obsProvider, obsReach, obsEvidence := classifyBuiltinIngress(ingress, className, classes, classParams)

	// An explicit operator label on the IngressClass wins over the built-in class
	// classification: "true" trusts a class whose edge LB is provisioned outside the
	// cluster (e.g. ingress-nginx fronted by a standalone-NEG L7 LB), "false" suppresses
	// a class the plugin would otherwise treat as public.
	if class, ok := classes[className]; ok {
		if reachable, set := parseReachableLabel(class.Labels, internetReachableLabel); set {
			if reachable {
				if obsReach == routePublic {
					return obsProvider, routePublic, "observed", []string{obsEvidence}
				}
				provider := obsProvider
				if provider == "" {
					provider = "custom"
				}
				return provider, routePublic, "attested", []string{fmt.Sprintf("IngressClass %s labeled %s=true", className, internetReachableLabel)}
			}
			ev := []string{fmt.Sprintf("IngressClass %s labeled %s=false", className, internetReachableLabel)}
			if obsReach == routePublic && obsEvidence != "" {
				ev = append(ev, fmt.Sprintf("Operator attestation overrides observed public ingress signal: %s", obsEvidence))
			}
			return "custom", routeInternal, "attested", ev
		}
	}
	// The central negative list is an operator attestation that an upstream
	// control, such as IP allowlisting, makes this class non-internet-reachable.
	// It overrides both the central positive list and built-in detection.
	if className != "" {
		if _, ok := negativeClassOverrides[className]; ok {
			ev := []string{fmt.Sprintf("Ingress %s/%s uses class %s declared not internet-reachable by cluster ConfigMap %s", ingress.Namespace, ingress.Name, className, ConfigKeyNotInternetAccessibleIngressClasses)}
			if obsReach == routePublic && obsEvidence != "" {
				ev = append(ev, fmt.Sprintf("Operator attestation overrides observed public ingress signal: %s", obsEvidence))
			}
			return "", routeInternal, "attested", ev
		}
	}
	// A class named in the cluster ConfigMap's internetAccessibleIngressClasses is an
	// operator declaration equivalent to internetReachableLabel=true, but without
	// labeling the resource. The per-class label above (if set) still wins, and
	// already-public built-in classes stay "observed".
	if obsReach != routePublic && className != "" {
		if _, ok := classOverrides[className]; ok {
			provider := obsProvider
			if provider == "" {
				provider = "custom"
			}
			return provider, routePublic, "attested", []string{fmt.Sprintf("IngressClass %s declared internet-accessible by cluster ConfigMap %s", className, ConfigKeyInternetAccessibleIngressClasses)}
		}
	}
	if obsReach == routeUnknown {
		return obsProvider, routeUnknown, "", nil
	}
	return obsProvider, obsReach, "observed", []string{obsEvidence}
}

func isGKEIngressController(controller string) bool {
	c := strings.TrimSpace(controller)
	return c == "" || c == "k8s.io/ingress-gce" || strings.HasPrefix(c, "networking.gke.io/")
}

func isAWSALBController(controller string) bool {
	switch strings.TrimSpace(controller) {
	case "ingress.k8s.aws/alb", "eks.amazonaws.com/alb":
		return true
	default:
		return false
	}
}

func classifyBuiltinIngress(ingress networkingv1.Ingress, className string, classes map[string]networkingv1.IngressClass, classParams map[string]ingressClassParamsInfo) (string, routeReachability, string) {
	class, hasClass := classes[className]
	switch className {
	case "gce":
		if hasClass && !isGKEIngressController(class.Spec.Controller) {
			return "", routeUnknown, ""
		}
		return "gke", routePublic, fmt.Sprintf("GKE Ingress %s/%s uses public class gce", ingress.Namespace, ingress.Name)
	case "gce-internal":
		if hasClass && !isGKEIngressController(class.Spec.Controller) {
			return "", routeUnknown, ""
		}
		return "gke", routeInternal, fmt.Sprintf("GKE Ingress %s/%s uses internal class gce-internal", ingress.Namespace, ingress.Name)
	}

	isExplicitALBClass := className == "alb"
	if isExplicitALBClass && hasClass {
		if c := strings.TrimSpace(class.Spec.Controller); c != "" && !isAWSALBController(c) {
			return "", routeUnknown, ""
		}
	}
	isCustomAWSALBClass := hasClass && isAWSALBController(class.Spec.Controller)
	if isExplicitALBClass || isCustomAWSALBClass {
		scheme := strings.TrimSpace(ingress.Annotations["alb.ingress.kubernetes.io/scheme"])
		paramsName := ""
		paramsScheme := ""
		if hasClass && isAWSALBController(class.Spec.Controller) {
			paramsName = ingressClassParamsName(class)
			paramsScheme = classParams[paramsName].scheme
		}
		// In AWS Load Balancer Controller, an explicit IngressClassParams scheme
		// overrides the Ingress annotation. Check internet-facing in params before
		// accepting an internal annotation; also keep an internet-facing annotation
		// conservative (public) if params say internal.
		if strings.EqualFold(paramsScheme, "internet-facing") {
			if strings.EqualFold(scheme, "internet-facing") {
				return "aws", routePublic, fmt.Sprintf("AWS ALB Ingress %s/%s uses internet-facing scheme", ingress.Namespace, ingress.Name)
			}
			return "aws", routePublic, fmt.Sprintf("AWS ALB IngressClassParams %s uses internet-facing scheme", paramsName)
		}
		if strings.EqualFold(scheme, "internet-facing") {
			return "aws", routePublic, fmt.Sprintf("AWS ALB Ingress %s/%s uses internet-facing scheme", ingress.Namespace, ingress.Name)
		}
		if strings.EqualFold(paramsScheme, "internal") {
			return "aws", routeInternal, fmt.Sprintf("AWS ALB IngressClassParams %s uses internal scheme", paramsName)
		}
		if strings.EqualFold(scheme, "internal") {
			return "aws", routeInternal, fmt.Sprintf("AWS ALB Ingress %s/%s uses internal scheme", ingress.Namespace, ingress.Name)
		}
		return "aws", routeUnknown, ""
	}
	if hasClass && strings.TrimSpace(class.Spec.Controller) != "" && isGKEIngressController(class.Spec.Controller) {
		return "gke", routeUnknown, ""
	}
	return "", routeUnknown, ""
}

func ingressClassName(ingress networkingv1.Ingress) string {
	if ingress.Spec.IngressClassName != nil {
		return *ingress.Spec.IngressClassName
	}
	return ingress.Annotations["kubernetes.io/ingress.class"]
}

func ingressClassParamsName(class networkingv1.IngressClass) string {
	if class.Spec.Parameters == nil {
		return ""
	}
	if class.Spec.Parameters.APIGroup != nil && *class.Spec.Parameters.APIGroup != "" && *class.Spec.Parameters.APIGroup != "elbv2.k8s.aws" {
		return ""
	}
	if class.Spec.Parameters.Kind != "" && class.Spec.Parameters.Kind != "IngressClassParams" {
		return ""
	}
	return class.Spec.Parameters.Name
}

func ingressServiceRefs(ingress networkingv1.Ingress) []ingressServiceRef {
	seen := map[ingressServiceRef]struct{}{}
	var refs []ingressServiceRef
	add := func(backend networkingv1.IngressBackend) {
		if backend.Service == nil || backend.Service.Name == "" {
			return
		}
		ref := ingressServiceRef{
			name:       backend.Service.Name,
			portName:   backend.Service.Port.Name,
			portNumber: backend.Service.Port.Number,
		}
		if _, ok := seen[ref]; ok {
			return
		}
		seen[ref] = struct{}{}
		refs = append(refs, ref)
	}
	if ingress.Spec.DefaultBackend != nil {
		add(*ingress.Spec.DefaultBackend)
	}
	for _, rule := range ingress.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		for _, path := range rule.HTTP.Paths {
			add(path.Backend)
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].name != refs[j].name {
			return refs[i].name < refs[j].name
		}
		if refs[i].portName != refs[j].portName {
			return refs[i].portName < refs[j].portName
		}
		return refs[i].portNumber < refs[j].portNumber
	})
	return refs
}

func indexIngressClasses(classes []networkingv1.IngressClass) map[string]networkingv1.IngressClass {
	index := make(map[string]networkingv1.IngressClass, len(classes))
	for _, class := range classes {
		index[class.Name] = class
	}
	return index
}

type ingressClassParamsInfo struct {
	scheme string
	wafSet bool
	wafRef string
}

func indexIngressClassParams(objects []unstructured.Unstructured) map[string]ingressClassParamsInfo {
	index := map[string]ingressClassParamsInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "elbv2.k8s.aws", "IngressClassParams") {
			continue
		}
		scheme, _, _ := unstructured.NestedString(object.Object, "spec", "scheme")
		info := ingressClassParamsInfo{scheme: strings.TrimSpace(scheme)}
		for _, field := range []string{"wafv2AclArn", "wafv2AclName"} {
			val, ok, _ := unstructured.NestedString(object.Object, "spec", field)
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" {
				continue
			}
			info.wafSet = true
			if !strings.EqualFold(val, "none") {
				info.wafRef = val
			}
			break
		}
		if info.scheme != "" || info.wafSet {
			index[object.GetName()] = info
		}
	}
	return index
}

func awsALBProtection(ingress networkingv1.Ingress, service corev1.Service, classes map[string]networkingv1.IngressClass, classParams map[string]ingressClassParamsInfo) (protectionInfo, bool) {
	protection := model.AccessProtection{Provider: "aws"}
	var evidenceParts []string

	authType := strings.ToLower(awsAnnotation(service.Annotations, ingress.Annotations, "alb.ingress.kubernetes.io/auth-type"))
	if authType == "oidc" || authType == "cognito" {
		unauthenticatedAction := strings.ToLower(awsAnnotation(service.Annotations, ingress.Annotations, "alb.ingress.kubernetes.io/auth-on-unauthenticated-request"))
		if unauthenticatedAction == "" || unauthenticatedAction == "authenticate" || unauthenticatedAction == "deny" {
			authEvidence := fmt.Sprintf("AWS ALB Ingress %s/%s uses %s authentication", ingress.Namespace, ingress.Name, authType)
			protection.Type = authType
			protection.Enabled = true
			protection.Evidence = authEvidence
			evidenceParts = append(evidenceParts, authEvidence)
		}
	}

	wafRef := ""
	wafSource := ""
	className := ingressClassName(ingress)
	if class, ok := classes[className]; ok && isAWSALBController(class.Spec.Controller) {
		paramsName := ingressClassParamsName(class)
		if params, hasParams := classParams[paramsName]; hasParams && params.wafSet {
			wafRef = params.wafRef
			wafSource = paramsName
		} else {
			wafRef = awsIngressWAFRef(ingress.Annotations)
		}
	} else {
		wafRef = awsIngressWAFRef(ingress.Annotations)
	}
	if wafRef != "" {
		wafEvidence := fmt.Sprintf("AWS ALB Ingress %s/%s attaches AWS WAF %s", ingress.Namespace, ingress.Name, wafRef)
		if wafSource != "" {
			wafEvidence = fmt.Sprintf("AWS ALB IngressClassParams %s attaches AWS WAF %s", wafSource, wafRef)
		}
		protection.SecurityPolicy = &model.SecurityPolicy{
			Type:     "aws-waf",
			Name:     wafRef,
			Provider: "aws",
			Evidence: wafEvidence,
		}
		evidenceParts = append(evidenceParts, wafEvidence)
	}

	if !protection.Enabled && protection.SecurityPolicy == nil {
		return protectionInfo{}, false
	}
	return protectionInfo{
		protection: protection,
		evidence:   strings.Join(evidenceParts, "; "),
	}, true
}

func awsIngressWAFRef(annotations map[string]string) string {
	for _, key := range []string{
		"alb.ingress.kubernetes.io/wafv2-acl-arn",
		"alb.ingress.kubernetes.io/wafv2-acl-name",
		"alb.ingress.kubernetes.io/waf-acl-id",
		"alb.ingress.kubernetes.io/web-acl-id",
	} {
		val := strings.TrimSpace(annotations[key])
		if val == "" {
			continue
		}
		if strings.EqualFold(val, "none") {
			return ""
		}
		return val
	}
	return ""
}

func indexBackendConfigs(objects []unstructured.Unstructured) map[serviceKey]protectionInfo {
	configs := map[serviceKey]protectionInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "cloud.google.com", "BackendConfig") {
			continue
		}
		enabled, _, _ := unstructured.NestedBool(object.Object, "spec", "iap", "enabled")
		policyName, _, _ := unstructured.NestedString(object.Object, "spec", "securityPolicy", "name")
		policyName = strings.TrimSpace(policyName)
		protection := model.AccessProtection{Provider: "gke"}
		var evidenceParts []string
		if enabled {
			iapEvidence := fmt.Sprintf("GKE BackendConfig %s/%s enables IAP", object.GetNamespace(), object.GetName())
			protection.Type = "iap"
			protection.Enabled = true
			protection.Evidence = iapEvidence
			evidenceParts = append(evidenceParts, iapEvidence)
		}
		if policyName != "" {
			armorEvidence := fmt.Sprintf("GKE BackendConfig %s/%s attaches Cloud Armor policy %s", object.GetNamespace(), object.GetName(), policyName)
			protection.SecurityPolicy = &model.SecurityPolicy{
				Type:     "cloud-armor",
				Name:     policyName,
				Provider: "gke",
				Evidence: armorEvidence,
			}
			evidenceParts = append(evidenceParts, armorEvidence)
		}
		configs[serviceKey{namespace: object.GetNamespace(), name: object.GetName()}] = protectionInfo{
			protection: protection,
			evidence:   strings.Join(evidenceParts, "; "),
		}
	}
	return configs
}

func backendConfigProtection(service corev1.Service, ref ingressServiceRef, configs map[serviceKey]protectionInfo) (protectionInfo, bool) {
	names := backendConfigForServicePort(service, ref)
	if len(names) == 0 {
		return protectionInfo{}, false
	}
	resolved := make([]protectionInfo, 0, len(names))
	resolvedNames := make([]string, 0, len(names))
	allIAP := true
	allArmor := true
	for _, configName := range names {
		if configName == "" {
			return protectionInfo{}, false
		}
		configKey := serviceKey{namespace: service.Namespace, name: configName}
		raw, ok := configs[configKey]
		if !ok {
			return protectionInfo{}, false
		}
		if !raw.protection.Enabled {
			allIAP = false
		}
		if raw.protection.SecurityPolicy == nil {
			allArmor = false
		}
		resolved = append(resolved, raw)
		resolvedNames = append(resolvedNames, configName)
	}
	if !allIAP && !allArmor {
		return protectionInfo{}, false
	}
	copied := copyProtection(resolved[0].protection)
	configName := resolvedNames[0]
	var evidenceParts []string
	if allIAP {
		iapEvidence := fmt.Sprintf("GKE BackendConfig %s/%s enables IAP for Service %s/%s", service.Namespace, configName, service.Namespace, service.Name)
		copied.Enabled = true
		copied.Type = "iap"
		copied.Evidence = iapEvidence
		evidenceParts = append(evidenceParts, iapEvidence)
	} else {
		copied.Enabled = false
		copied.Type = ""
		copied.Evidence = ""
	}
	if allArmor && copied.SecurityPolicy != nil {
		armorEvidence := fmt.Sprintf("GKE BackendConfig %s/%s attaches Cloud Armor policy %s to Service %s/%s", service.Namespace, configName, copied.SecurityPolicy.Name, service.Namespace, service.Name)
		copied.SecurityPolicy.Evidence = armorEvidence
		evidenceParts = append(evidenceParts, armorEvidence)
	} else {
		copied.SecurityPolicy = nil
	}
	return protectionInfo{
		protection: *copied,
		evidence:   strings.Join(evidenceParts, "; "),
	}, true
}

func indexGCPBackendPolicies(objects []unstructured.Unstructured) map[serviceKey]protectionInfo {
	index := map[serviceKey]protectionInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "networking.gke.io", "GCPBackendPolicy") {
			continue
		}
		targetKind, _, _ := unstructured.NestedString(object.Object, "spec", "targetRef", "kind")
		if targetKind != "" && targetKind != "Service" {
			continue
		}
		serviceName, _, _ := unstructured.NestedString(object.Object, "spec", "targetRef", "name")
		if serviceName == "" {
			continue
		}
		enabled, _, _ := unstructured.NestedBool(object.Object, "spec", "default", "iap", "enabled")
		cloudArmorPolicy := gcpBackendPolicyCloudArmorPolicy(object)
		if !enabled && cloudArmorPolicy == "" {
			continue
		}
		protection := model.AccessProtection{Provider: "gke"}
		var evidence string
		if enabled {
			evidence = fmt.Sprintf("GKE GCPBackendPolicy %s/%s enables IAP for Service %s/%s", object.GetNamespace(), object.GetName(), object.GetNamespace(), serviceName)
			protection.Type = "iap"
			protection.Enabled = true
			protection.Evidence = evidence
		}
		if cloudArmorPolicy != "" {
			armorEvidence := fmt.Sprintf("GKE GCPBackendPolicy %s/%s attaches Cloud Armor policy %s to Service %s/%s", object.GetNamespace(), object.GetName(), cloudArmorPolicy, object.GetNamespace(), serviceName)
			protection.SecurityPolicy = &model.SecurityPolicy{
				Type:     "cloud-armor",
				Name:     cloudArmorPolicy,
				Provider: "gke",
				Evidence: armorEvidence,
			}
			if evidence == "" {
				evidence = armorEvidence
			} else {
				evidence += "; " + armorEvidence
			}
		}
		index[serviceKey{namespace: object.GetNamespace(), name: serviceName}] = protectionInfo{
			protection: protection,
			evidence:   evidence,
		}
	}
	return index
}

func gcpBackendPolicyCloudArmorPolicy(object unstructured.Unstructured) string {
	if policy, ok, _ := unstructured.NestedString(object.Object, "spec", "default", "securityPolicy"); ok {
		return policy
	}
	if policy, ok, _ := unstructured.NestedString(object.Object, "spec", "default", "securityPolicy", "name"); ok {
		return policy
	}
	return ""
}

func indexBackendTLSPolicies(objects []unstructured.Unstructured) map[serviceKey]map[string]struct{} {
	index := map[serviceKey]map[string]struct{}{}
	for _, object := range objects {
		if !hasGroupKind(object, "gateway.networking.k8s.io", "BackendTLSPolicy") {
			continue
		}
		targetRefs, _, _ := unstructured.NestedSlice(object.Object, "spec", "targetRefs")
		for _, item := range targetRefs {
			ref, ok := item.(map[string]any)
			if !ok {
				continue
			}
			group, _ := ref["group"].(string)
			kind, _ := ref["kind"].(string)
			name, _ := ref["name"].(string)
			if (group != "" && group != "core") || kind != "Service" || name == "" {
				continue
			}
			section, _ := ref["sectionName"].(string)
			key := serviceKey{namespace: object.GetNamespace(), name: name}
			if index[key] == nil {
				index[key] = map[string]struct{}{}
			}
			index[key][strings.TrimSpace(section)] = struct{}{}
		}
	}
	return index
}

func analyzeGatewayRoutes(
	objects []unstructured.Unstructured,
	services map[serviceKey]corev1.Service,
	gateways map[serviceKey]gatewayInfo,
	awsGatewayLBs map[serviceKey]awsGatewayLBInfo,
	awsTargetGroups map[serviceKey]routeProtocolInfo,
	gcpBackendPolicies map[serviceKey]protectionInfo,
	backendTLSPolicies map[serviceKey]map[string]struct{},
	referenceGrants map[string][]referenceGrantInfo,
) routeAnalysis {
	out := routeAnalysis{}
	for _, route := range objects {
		routeKind := route.GetKind()
		if !hasAPIGroup(route, "gateway.networking.k8s.io") || !isGatewayRouteKind(routeKind) {
			continue
		}
		backends := routeBackendRoutes(route)
		parents := routeParentRefs(route)
		if len(parents) == 0 {
			for _, backend := range backends {
				serviceNamespace := backend.ref.namespace
				if serviceNamespace == "" {
					serviceNamespace = route.GetNamespace()
				}
				out.markUnresolved(serviceKey{namespace: serviceNamespace, name: backend.ref.name})
			}
			continue
		}
		for _, parent := range parents {
			if !isGatewayParentRef(parent) {
				for _, backend := range backends {
					serviceNamespace := backend.ref.namespace
					if serviceNamespace == "" {
						serviceNamespace = route.GetNamespace()
					}
					out.markUnresolved(serviceKey{namespace: serviceNamespace, name: backend.ref.name})
				}
				continue
			}
			parentNamespace := parent.namespace
			if parentNamespace == "" {
				parentNamespace = route.GetNamespace()
			}
			gatewayKey := serviceKey{namespace: parentNamespace, name: parent.name}
			gateway, ok := gateways[gatewayKey]
			reachability := routeUnknown
			provider := ""
			basis := ""
			var evidence []string
			if ok {
				reachability = gateway.reachability
				provider = gateway.provider
				basis = gateway.basis
				if len(gateway.evidence) > 0 {
					evidence = append(evidence, gateway.evidence...)
				}
				if awsLB, hasAWS := awsGatewayLBs[gatewayKey]; hasAWS {
					if gateway.forcedNotInternetAccessible {
						if awsLB.reachability == routePublic && awsLB.evidence != "" {
							evidence = append(evidence, fmt.Sprintf("Operator attestation overrides observed public gateway signal: %s", awsLB.evidence))
						}
					} else {
						switch awsLB.reachability {
						case routePublic:
							reachability = routePublic
							provider = "aws"
							basis = "observed"
							evidence = []string{awsLB.evidence}
						case routeInternal:
							if reachability == routeUnknown && awsLB.explicit {
								reachability = routeInternal
								provider = "aws"
								basis = "observed"
								evidence = []string{awsLB.evidence}
							}
						case routeUnknown:
							if (provider == "" || provider == "custom") && reachability == routePublic && awsLB.explicit {
								provider = "aws"
							}
						}
					}
				}
			}
			for _, backend := range backends {
				serviceNamespace := backend.ref.namespace
				if serviceNamespace == "" {
					serviceNamespace = route.GetNamespace()
				}
				key := serviceKey{namespace: serviceNamespace, name: backend.ref.name}
				if serviceNamespace != route.GetNamespace() && !referenceGrantAllows(referenceGrants[serviceNamespace], route, backend.ref) {
					// Mark cross-namespace backends without a visible ReferenceGrant
					// unresolved so grant collection/version gaps never produce a
					// synthesized negative.
					out.markUnresolved(key)
					continue
				}
				if reachability == routeUnknown {
					out.markUnresolved(key)
					out.markActiveBypass(key)
					continue
				}
				routeMetadata := backend.metadata
				routeMetadata.BackendNamespace = serviceNamespace
				routeMetadata.BackendService = backend.ref.name
				service, hasService := services[key]
				if hasService {
					applyServicePortMetadata(&routeMetadata, service, "", backend.portNumber)
				}
				applyRouteProtocol(&routeMetadata, gatewayRouteProtocol(routeKind))
				if provider == "aws" {
					applyRouteProtocol(&routeMetadata, awsTargetGroups[key])
				}
				if provider == "gke" && hasService {
					applyRouteProtocol(&routeMetadata, gkeGatewayProtocol(routeKind, service, backend.portNumber, backendTLSPolicies))
				}
				if reachability == routeInternal {
					out.internalCandidates = append(out.internalCandidates, serviceExposure{
						serviceNamespace: key.namespace,
						serviceName:      key.name,
						exposure: model.Exposure{
							InternetAccessible: false,
							AssessmentStatus:   "assessed",
							AssessmentBasis:    basis,
							Provider:           provider,
							RouteKind:          routeKind,
							RouteName:          route.GetName(),
							Routes:             []model.RouteMetadata{routeMetadata},
							Evidence:           append([]string(nil), evidence...),
						},
					})
					continue
				}
				exposure := model.Exposure{
					InternetAccessible: true,
					Provider:           provider,
					RouteKind:          routeKind,
					RouteName:          route.GetName(),
					Routes:             []model.RouteMetadata{routeMetadata},
					Evidence:           append([]string(nil), evidence...),
				}
				isL7Route := routeKind == "HTTPRoute" || routeKind == "GRPCRoute"
				if isL7Route && provider == "gke" {
					if protection, ok := gcpBackendPolicies[key]; ok {
						if protection.protection.Enabled {
							exposure.InternetAccessible = false
						}
						exposure.Protection = copyProtection(protection.protection)
						exposure.Evidence = append(exposure.Evidence, protection.evidence)
					}
				}
				if isL7Route && provider == "aws" && !strings.EqualFold(strings.TrimSpace(gateway.className), "aws-nlb") {
					if awsLB, hasAWS := awsGatewayLBs[gatewayKey]; hasAWS && awsLB.wafPolicy != nil {
						sp := *awsLB.wafPolicy
						exposure.Protection = copyProtection(model.AccessProtection{
							Provider:       "aws",
							SecurityPolicy: &sp,
						})
						if sp.Evidence != "" {
							exposure.Evidence = append(exposure.Evidence, sp.Evidence)
						}
					}
				}
				out.exposures = append(out.exposures, serviceExposure{serviceNamespace: key.namespace, serviceName: key.name, exposure: exposure})
			}
		}
	}
	return out
}

func indexGateways(objects []unstructured.Unstructured, classOverrides, negativeClassOverrides map[string]struct{}) map[serviceKey]gatewayInfo {
	index := map[serviceKey]gatewayInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "gateway.networking.k8s.io", "Gateway") {
			continue
		}
		className, _, _ := unstructured.NestedString(object.Object, "spec", "gatewayClassName")
		provider, reachability := classifyGatewayClass(className)
		basis := ""
		var evidence []string
		obsPublicEvidence := ""
		if provider == "gke" {
			switch reachability {
			case routePublic:
				basis = "observed"
				obsPublicEvidence = fmt.Sprintf("GKE Gateway %s/%s uses public class %s", object.GetNamespace(), object.GetName(), className)
				evidence = []string{obsPublicEvidence}
			case routeInternal:
				basis = "observed"
				evidence = []string{fmt.Sprintf("GKE Gateway %s/%s uses internal class %s", object.GetNamespace(), object.GetName(), className)}
			}
		}
		// A central negative class attestation overrides both built-in public-class
		// detection and the central positive list.
		if className != "" {
			if _, ok := negativeClassOverrides[className]; ok {
				provider = ""
				reachability = routeInternal
				basis = "attested"
				evidence = []string{fmt.Sprintf("Gateway %s/%s uses class %s declared not internet-reachable by cluster ConfigMap %s", object.GetNamespace(), object.GetName(), className, ConfigKeyNotInternetAccessibleGatewayClasses)}
				if obsPublicEvidence != "" {
					evidence = append(evidence, fmt.Sprintf("Operator attestation overrides observed public gateway signal: %s", obsPublicEvidence))
				}
			}
		}
		// A class named in the cluster ConfigMap's internetAccessibleGatewayClasses is an
		// operator declaration that the class is internet-reachable (its edge LB is built
		// outside Kubernetes). Built-in public classes already resolved above are
		// left untouched unless a central negative attestation suppresses them.
		if reachability != routePublic && className != "" {
			if _, blocked := negativeClassOverrides[className]; !blocked {
				if _, ok := classOverrides[className]; ok {
					provider = "custom"
					reachability = routePublic
					basis = "attested"
					evidence = []string{fmt.Sprintf("Gateway %s/%s uses class %s declared internet-accessible by cluster ConfigMap %s", object.GetNamespace(), object.GetName(), className, ConfigKeyInternetAccessibleGatewayClasses)}
				}
			}
		}
		index[serviceKey{namespace: object.GetNamespace(), name: object.GetName()}] = gatewayInfo{
			className:                   className,
			provider:                    provider,
			reachability:                reachability,
			basis:                       basis,
			forcedNotInternetAccessible: containsStringSet(negativeClassOverrides, className),
			evidence:                    evidence,
		}
	}
	return index
}

func classifyGatewayClass(className string) (string, routeReachability) {
	switch className {
	case "gke-l7-global-external-managed", "gke-l7-regional-external-managed", "gke-l7-gxlb", "gke-l7-gxlb-mc":
		return "gke", routePublic
	case "gke-l7-rilb", "gke-l7-rilb-mc":
		return "gke", routeInternal
	default:
		return "", routeUnknown
	}
}

func awsLoadBalancerConfigWAF(object unstructured.Unstructured) *model.SecurityPolicy {
	for _, nestedKey := range []string{"wafV2", "wafv2"} {
		wafMap, ok, _ := unstructured.NestedMap(object.Object, "spec", nestedKey)
		if !ok || wafMap == nil {
			continue
		}
		if enabled, hasEnabled := wafMap["enabled"].(bool); hasEnabled && !enabled {
			return nil
		}
		for _, field := range []string{"webACL", "aclArn", "webACLArn", "aclName"} {
			if raw, ok := wafMap[field].(string); ok {
				val := strings.TrimSpace(raw)
				if val == "" {
					continue
				}
				if strings.EqualFold(val, "none") {
					return nil
				}
				evidence := fmt.Sprintf("AWS Gateway LoadBalancerConfiguration %s/%s attaches AWS WAF %s", object.GetNamespace(), object.GetName(), val)
				return &model.SecurityPolicy{
					Type:     "aws-waf",
					Name:     val,
					Provider: "aws",
					Evidence: evidence,
				}
			}
		}
	}
	for _, topField := range []string{"wafv2ACLArn", "wafv2ACLName"} {
		if raw, ok, _ := unstructured.NestedString(object.Object, "spec", topField); ok {
			val := strings.TrimSpace(raw)
			if val == "" {
				continue
			}
			if strings.EqualFold(val, "none") {
				return nil
			}
			evidence := fmt.Sprintf("AWS Gateway LoadBalancerConfiguration %s/%s attaches AWS WAF %s", object.GetNamespace(), object.GetName(), val)
			return &model.SecurityPolicy{
				Type:     "aws-waf",
				Name:     val,
				Provider: "aws",
				Evidence: evidence,
			}
		}
	}
	return nil
}

func indexAWSGatewayLoadBalancers(objects []unstructured.Unstructured) map[serviceKey]awsGatewayLBInfo {
	index := map[serviceKey]awsGatewayLBInfo{}
	configSchemes := map[serviceKey]routeReachability{}
	configWAFs := map[serviceKey]*model.SecurityPolicy{}
	configExplicitlyBound := map[serviceKey]bool{}
	record := func(key serviceKey, info awsGatewayLBInfo) {
		existing, ok := index[key]
		if !ok {
			index[key] = info
			return
		}
		if !existing.explicit && info.explicit {
			index[key] = info
			return
		}
		if existing.explicit && !info.explicit {
			return
		}
		if !existing.explicit && !info.explicit {
			if existing.reachability != routePublic && info.reachability == routePublic {
				info.wafPolicy = nil
				index[key] = info
			}
			return
		}
		merged := existing
		switch {
		case existing.reachability == routePublic || info.reachability == routePublic:
			merged.reachability = routePublic
			if existing.reachability != routePublic {
				merged.evidence = info.evidence
			}
		case existing.reachability == routeInternal || info.reachability == routeInternal:
			merged.reachability = routeInternal
			if existing.reachability != routeInternal {
				merged.evidence = info.evidence
			}
		default:
			merged.reachability = routeUnknown
		}
		if existing.wafPolicy == nil || info.wafPolicy == nil {
			merged.wafPolicy = nil
		}
		index[key] = merged
	}

	for _, object := range objects {
		if !hasGroupKind(object, "gateway.k8s.aws", "LoadBalancerConfiguration") {
			continue
		}
		scheme, _, _ := unstructured.NestedString(object.Object, "spec", "scheme")
		reach := routeUnknown
		schemeWord := ""
		switch {
		case strings.EqualFold(scheme, "internet-facing"):
			reach = routePublic
			schemeWord = "internet-facing"
		case strings.EqualFold(scheme, "internal"):
			reach = routeInternal
			schemeWord = "internal"
		}
		configKey := serviceKey{namespace: object.GetNamespace(), name: object.GetName()}
		configSchemes[configKey] = reach
		wafPolicy := awsLoadBalancerConfigWAF(object)
		configWAFs[configKey] = wafPolicy
		targetName, _, _ := unstructured.NestedString(object.Object, "spec", "targetRef", "name")
		targetKind, _, _ := unstructured.NestedString(object.Object, "spec", "targetRef", "kind")
		targetGroup, _, _ := unstructured.NestedString(object.Object, "spec", "targetRef", "group")
		if targetName != "" && (targetKind == "" || targetKind == "Gateway") && (targetGroup == "" || targetGroup == "gateway.networking.k8s.io") {
			configExplicitlyBound[configKey] = true
			evidence := ""
			if schemeWord != "" {
				evidence = fmt.Sprintf("AWS Gateway %s/%s LoadBalancerConfiguration scheme is %s", object.GetNamespace(), targetName, schemeWord)
			}
			record(serviceKey{namespace: object.GetNamespace(), name: targetName}, awsGatewayLBInfo{
				reachability: reach,
				explicit:     true,
				evidence:     evidence,
				wafPolicy:    wafPolicy,
			})
			continue
		}
		// Name-match fallback without targetRef is kept only for public
		// detection so we never miss a positive; it is never used to infer an
		// internal negative or fabricate WAF attachment.
		if reach == routePublic {
			evidence := fmt.Sprintf("AWS Gateway %s/%s LoadBalancerConfiguration scheme is %s", object.GetNamespace(), object.GetName(), schemeWord)
			record(serviceKey{namespace: object.GetNamespace(), name: object.GetName()}, awsGatewayLBInfo{
				reachability: reach,
				explicit:     false,
				evidence:     evidence,
			})
		}
	}

	for _, object := range objects {
		if !hasGroupKind(object, "gateway.networking.k8s.io", "Gateway") {
			continue
		}
		group, _, _ := unstructured.NestedString(object.Object, "spec", "infrastructure", "parametersRef", "group")
		kind, _, _ := unstructured.NestedString(object.Object, "spec", "infrastructure", "parametersRef", "kind")
		configName, _, _ := unstructured.NestedString(object.Object, "spec", "infrastructure", "parametersRef", "name")
		if group != "gateway.k8s.aws" || kind != "LoadBalancerConfiguration" || configName == "" {
			continue
		}
		configNamespace, _, _ := unstructured.NestedString(object.Object, "spec", "infrastructure", "parametersRef", "namespace")
		if configNamespace == "" {
			configNamespace = object.GetNamespace()
		}
		configKey := serviceKey{namespace: configNamespace, name: configName}
		reach, ok := configSchemes[configKey]
		if !ok {
			continue
		}
		configExplicitlyBound[configKey] = true
		evidence := ""
		switch reach {
		case routePublic:
			evidence = fmt.Sprintf("AWS Gateway %s/%s references LoadBalancerConfiguration %s/%s with scheme internet-facing", object.GetNamespace(), object.GetName(), configNamespace, configName)
		case routeInternal:
			evidence = fmt.Sprintf("AWS Gateway %s/%s references LoadBalancerConfiguration %s/%s with scheme internal", object.GetNamespace(), object.GetName(), configNamespace, configName)
		}
		record(serviceKey{namespace: object.GetNamespace(), name: object.GetName()}, awsGatewayLBInfo{
			reachability: reach,
			explicit:     true,
			evidence:     evidence,
			wafPolicy:    configWAFs[configKey],
		})
	}

	// If any internet-facing LoadBalancerConfiguration is not explicitly bound
	// to a Gateway (for example, referenced by a GatewayClass parametersRef),
	// GatewayClass merging could override a Gateway-level internal scheme. Drop
	// internal verdicts so those Gateways stay conservatively unassessed.
	hasUnboundInternetFacing := false
	for configKey, reach := range configSchemes {
		if reach == routePublic && !configExplicitlyBound[configKey] {
			hasUnboundInternetFacing = true
			break
		}
	}
	if hasUnboundInternetFacing {
		for gwKey, info := range index {
			if info.reachability == routeInternal {
				delete(index, gwKey)
			}
		}
	}

	return index
}

func indexAWSTargetGroupConfigurations(objects []unstructured.Unstructured) map[serviceKey]routeProtocolInfo {
	index := map[serviceKey]routeProtocolInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "gateway.k8s.aws", "TargetGroupConfiguration") {
			continue
		}
		serviceName, _, _ := unstructured.NestedString(object.Object, "spec", "targetReference", "name")
		if serviceName == "" {
			continue
		}
		serviceNamespace, _, _ := unstructured.NestedString(object.Object, "spec", "targetReference", "namespace")
		if serviceNamespace == "" {
			serviceNamespace = object.GetNamespace()
		}
		protocol, _, _ := unstructured.NestedString(object.Object, "spec", "protocol")
		protocolVersion, _, _ := unstructured.NestedString(object.Object, "spec", "protocolVersion")
		info := protocolInfo("", protocol, protocolVersion)
		index[serviceKey{namespace: serviceNamespace, name: serviceName}] = info
	}
	return index
}

func isGatewayRouteKind(kind string) bool {
	switch kind {
	case "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute":
		return true
	default:
		return false
	}
}

func indexReferenceGrants(objects []unstructured.Unstructured) map[string][]referenceGrantInfo {
	index := map[string][]referenceGrantInfo{}
	for _, object := range objects {
		if !hasGroupKind(object, "gateway.networking.k8s.io", "ReferenceGrant") {
			continue
		}
		grant := referenceGrantInfo{
			from: referenceGrantFromRefs(object),
			to:   referenceGrantToRefs(object),
		}
		if len(grant.from) == 0 || len(grant.to) == 0 {
			continue
		}
		index[object.GetNamespace()] = append(index[object.GetNamespace()], grant)
	}
	return index
}

func referenceGrantFromRefs(object unstructured.Unstructured) []referenceGrantFrom {
	items, _, _ := unstructured.NestedSlice(object.Object, "spec", "from")
	refs := make([]referenceGrantFrom, 0, len(items))
	for _, item := range items {
		ref, ok := item.(map[string]any)
		if !ok {
			continue
		}
		group, _ := ref["group"].(string)
		kind, _ := ref["kind"].(string)
		namespace, _ := ref["namespace"].(string)
		if group == "" || kind == "" || namespace == "" {
			continue
		}
		refs = append(refs, referenceGrantFrom{group: group, kind: kind, namespace: namespace})
	}
	return refs
}

func referenceGrantToRefs(object unstructured.Unstructured) []referenceGrantTo {
	items, _, _ := unstructured.NestedSlice(object.Object, "spec", "to")
	refs := make([]referenceGrantTo, 0, len(items))
	for _, item := range items {
		ref, ok := item.(map[string]any)
		if !ok {
			continue
		}
		group, _ := ref["group"].(string)
		kind, _ := ref["kind"].(string)
		name, _ := ref["name"].(string)
		if kind == "" {
			continue
		}
		refs = append(refs, referenceGrantTo{group: group, kind: kind, name: name})
	}
	return refs
}

func referenceGrantAllows(grants []referenceGrantInfo, route unstructured.Unstructured, backend objectRef) bool {
	for _, grant := range grants {
		if !referenceGrantAllowsFrom(grant, route) {
			continue
		}
		if referenceGrantAllowsTo(grant, backend) {
			return true
		}
	}
	return false
}

func referenceGrantAllowsFrom(grant referenceGrantInfo, route unstructured.Unstructured) bool {
	routeGroup := apiGroup(route.GetAPIVersion())
	for _, from := range grant.from {
		if from.group == routeGroup && from.kind == route.GetKind() && from.namespace == route.GetNamespace() {
			return true
		}
	}
	return false
}

func referenceGrantAllowsTo(grant referenceGrantInfo, backend objectRef) bool {
	for _, to := range grant.to {
		if to.group != backend.group || to.kind != backend.kind {
			continue
		}
		if to.name == "" || to.name == backend.name {
			return true
		}
	}
	return false
}

type objectRef struct {
	namespace string
	name      string
	group     string
	kind      string
}

type referenceGrantInfo struct {
	from []referenceGrantFrom
	to   []referenceGrantTo
}

type referenceGrantFrom struct {
	group     string
	kind      string
	namespace string
}

type referenceGrantTo struct {
	group string
	kind  string
	name  string
}

func isGatewayParentRef(parent objectRef) bool {
	if parent.group != "" && parent.group != "gateway.networking.k8s.io" {
		return false
	}
	return parent.kind == "" || parent.kind == "Gateway"
}

func routeParentRefs(route unstructured.Unstructured) []objectRef {
	refs, _, _ := unstructured.NestedSlice(route.Object, "spec", "parentRefs")
	result := make([]objectRef, 0, len(refs))
	for _, item := range refs {
		ref, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := ref["name"].(string)
		if name == "" {
			continue
		}
		namespace, _ := ref["namespace"].(string)
		group, _ := ref["group"].(string)
		kind, _ := ref["kind"].(string)
		result = append(result, objectRef{namespace: namespace, name: name, group: group, kind: kind})
	}
	return result
}

type routeBackendInfo struct {
	ref        objectRef
	portNumber int32
	metadata   model.RouteMetadata
}

func routeBackendRoutes(route unstructured.Unstructured) []routeBackendInfo {
	seen := map[string]struct{}{}
	var result []routeBackendInfo
	hostnames := stringSlice(route.Object, "spec", "hostnames")
	rules, _, _ := unstructured.NestedSlice(route.Object, "spec", "rules")
	for _, ruleItem := range rules {
		rule, ok := ruleItem.(map[string]any)
		if !ok {
			continue
		}
		backendRefs, _ := rule["backendRefs"].([]any)
		for _, backendItem := range backendRefs {
			backend, ok := backendItem.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := backend["kind"].(string)
			if kind == "" {
				kind = "Service"
			}
			group, _ := backend["group"].(string)
			if group != "" || kind != "Service" {
				continue
			}
			name, _ := backend["name"].(string)
			if name == "" {
				continue
			}
			if _, hasWeight := backend["weight"]; hasWeight && int32Field(backend, "weight") == 0 {
				continue
			}
			namespace, _ := backend["namespace"].(string)
			ref := objectRef{namespace: namespace, name: name, group: group, kind: kind}
			portNumber := int32Field(backend, "port")
			seenKey := strings.Join([]string{namespace, name, fmt.Sprint(portNumber)}, "\x00")
			if _, ok := seen[seenKey]; ok {
				continue
			}
			seen[seenKey] = struct{}{}
			result = append(result, routeBackendInfo{
				ref:        ref,
				portNumber: portNumber,
				metadata:   gatewayRouteMetadata(route, rule, hostnames),
			})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ref.namespace != result[j].ref.namespace {
			return result[i].ref.namespace < result[j].ref.namespace
		}
		if result[i].ref.name != result[j].ref.name {
			return result[i].ref.name < result[j].ref.name
		}
		return result[i].portNumber < result[j].portNumber
	})
	return result
}

func ingressBackendMatchesRef(svc *networkingv1.IngressServiceBackend, ref ingressServiceRef) bool {
	if svc == nil || svc.Name != ref.name {
		return false
	}
	return svc.Port.Name == ref.portName && svc.Port.Number == ref.portNumber
}

func ingressRefHasRootPath(ingress networkingv1.Ingress, ref ingressServiceRef) bool {
	hasAnyPath := false
	for _, rule := range ingress.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		for _, path := range rule.HTTP.Paths {
			if !ingressBackendMatchesRef(path.Backend.Service, ref) {
				continue
			}
			hasAnyPath = true
			if path.Path == "" || path.Path == "/" {
				return true
			}
		}
	}
	if !hasAnyPath && ingress.Spec.DefaultBackend != nil && ingressBackendMatchesRef(ingress.Spec.DefaultBackend.Service, ref) {
		return true
	}
	return false
}

func ingressRouteMetadata(ingress networkingv1.Ingress, service corev1.Service, ref ingressServiceRef, provider string, classes map[string]networkingv1.IngressClass) model.RouteMetadata {
	metadata := model.RouteMetadata{
		Kind:             "Ingress",
		Namespace:        ingress.Namespace,
		Name:             ingress.Name,
		BackendNamespace: ingress.Namespace,
		BackendService:   ref.name,
	}
	applyServicePortMetadata(&metadata, service, ref.portName, ref.portNumber)
	switch {
	case provider == "aws":
		applyRouteProtocol(&metadata, awsALBIngressProtocol(ingress, service))
	case provider == "gke":
		applyRouteProtocol(&metadata, gkeIngressProtocol(service, ref))
	case isNginxIngress(ingress, classes):
		applyRouteProtocol(&metadata, nginxIngressProtocol(ingress, service, ref))
	}
	for _, rule := range ingress.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		matchedRule := false
		for _, path := range rule.HTTP.Paths {
			if !ingressBackendMatchesRef(path.Backend.Service, ref) {
				continue
			}
			matchedRule = true
			routePath := model.RoutePath{Value: path.Path}
			if path.PathType != nil {
				routePath.Type = string(*path.PathType)
			}
			metadata.Paths = append(metadata.Paths, routePath)
		}
		if matchedRule && rule.Host != "" {
			metadata.Hostnames = appendUnique(metadata.Hostnames, rule.Host)
		}
	}
	return metadata
}

func gatewayRouteMetadata(route unstructured.Unstructured, rule map[string]any, hostnames []string) model.RouteMetadata {
	return model.RouteMetadata{
		Kind:      route.GetKind(),
		Namespace: route.GetNamespace(),
		Name:      route.GetName(),
		Hostnames: append([]string(nil), hostnames...),
		Paths:     gatewayRoutePaths(rule),
		Headers:   gatewayRouteHeaders(rule),
		Rewrites:  gatewayRouteRewrites(rule),
	}
}

func awsALBIngressProtocol(ingress networkingv1.Ingress, service corev1.Service) routeProtocolInfo {
	frontend := awsALBFrontendProtocol(ingress)
	backend := awsAnnotation(service.Annotations, ingress.Annotations, "alb.ingress.kubernetes.io/backend-protocol")
	version := awsAnnotation(service.Annotations, ingress.Annotations, "alb.ingress.kubernetes.io/backend-protocol-version")
	return protocolInfo(frontend, defaultString(backend, "HTTP"), defaultString(version, "HTTP1"))
}

func awsALBFrontendProtocol(ingress networkingv1.Ingress) string {
	listenPorts := strings.TrimSpace(ingress.Annotations["alb.ingress.kubernetes.io/listen-ports"])
	if listenPorts != "" {
		var ports []map[string]any
		if err := json.Unmarshal([]byte(listenPorts), &ports); err == nil {
			seenHTTP := false
			for _, port := range ports {
				for proto := range port {
					normalized := strings.ToUpper(strings.TrimSpace(proto))
					if normalized == "HTTPS" {
						return "HTTPS"
					}
					if normalized == "HTTP" {
						seenHTTP = true
					}
				}
			}
			if seenHTTP {
				return "HTTP"
			}
		}
	}
	if strings.TrimSpace(ingress.Annotations["alb.ingress.kubernetes.io/certificate-arn"]) != "" {
		return "HTTPS"
	}
	return "HTTP"
}

func awsAnnotation(serviceAnnotations, ingressAnnotations map[string]string, key string) string {
	if value := strings.TrimSpace(serviceAnnotations[key]); value != "" {
		return value
	}
	return strings.TrimSpace(ingressAnnotations[key])
}

func isNginxIngress(ingress networkingv1.Ingress, classes map[string]networkingv1.IngressClass) bool {
	className := ingressClassName(ingress)
	if class, ok := classes[className]; ok {
		controller := strings.TrimSpace(class.Spec.Controller)
		if controller == "k8s.io/ingress-nginx" {
			return true
		}
		if controller != "" {
			return false
		}
	}
	if strings.EqualFold(className, "nginx") {
		return true
	}
	// Never infer ingress-nginx from stale annotations when another explicit class name is set.
	if className != "" {
		return false
	}
	return strings.TrimSpace(ingress.Annotations["nginx.ingress.kubernetes.io/backend-protocol"]) != "" ||
		strings.TrimSpace(ingress.Annotations["nginx.ingress.kubernetes.io/ssl-passthrough"]) != ""
}

func servicePortIsTCP(port corev1.ServicePort) bool {
	return port.Protocol == "" || port.Protocol == corev1.ProtocolTCP
}

func nginxIngressProtocol(ingress networkingv1.Ingress, service corev1.Service, ref ingressServiceRef) routeProtocolInfo {
	port, hasPort := servicePortForBackendRef(service, ref.portName, ref.portNumber)
	if !hasPort || !servicePortIsTCP(port) {
		return routeProtocolInfo{}
	}
	if raw, exists := ingress.Annotations["nginx.ingress.kubernetes.io/canary"]; exists && strings.TrimSpace(raw) != "" {
		// Canary Ingresses inherit backend-protocol from their primary Ingress; fail closed.
		isCanary, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil || isCanary {
			return routeProtocolInfo{}
		}
	}
	if raw, exists := ingress.Annotations["nginx.ingress.kubernetes.io/ssl-passthrough"]; exists && strings.TrimSpace(raw) != "" {
		passthrough, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return routeProtocolInfo{}
		}
		if passthrough {
			if ingressRefHasRootPath(ingress, ref) {
				return routeProtocolInfo{TLSPassthrough: true}
			}
			// Non-root locations on an ssl-passthrough Ingress have uncertain effective delivery; fail closed.
			return routeProtocolInfo{}
		}
	}
	// Raw nginx snippets can override proxy_pass, grpc_pass, or proxy_http_version outside structured annotations; fail closed.
	for _, snippetKey := range []string{
		"nginx.ingress.kubernetes.io/configuration-snippet",
		"nginx.ingress.kubernetes.io/server-snippet",
		"nginx.ingress.kubernetes.io/stream-snippet",
	} {
		if strings.TrimSpace(ingress.Annotations[snippetKey]) != "" {
			return routeProtocolInfo{}
		}
	}
	http10 := false
	if raw := strings.TrimSpace(ingress.Annotations["nginx.ingress.kubernetes.io/proxy-http-version"]); raw != "" {
		switch raw {
		case "1.1":
		case "1.0":
			http10 = true
		default:
			return routeProtocolInfo{}
		}
	}
	backend := strings.TrimSpace(ingress.Annotations["nginx.ingress.kubernetes.io/backend-protocol"])
	if backend == "" {
		info := protocolInfo("", "HTTP", "HTTP1")
		if http10 {
			info.ALPN = nil
		}
		return info
	}
	switch strings.ToUpper(backend) {
	case "HTTP":
		info := protocolInfo("", "HTTP", "HTTP1")
		if http10 {
			info.ALPN = nil
		}
		return info
	case "HTTPS":
		info := protocolInfo("", "HTTPS", "HTTP1")
		if http10 {
			info.ALPN = nil
		}
		return info
	case "GRPC":
		return protocolInfo("", "GRPC", "GRPC")
	case "GRPCS":
		return protocolInfo("", "HTTPS", "GRPC")
	default:
		// Leave version and ALPN empty for non-HTTP/unknown protocols (e.g. FCGI, AUTO_HTTP) so consumers fail closed.
		return routeProtocolInfo{BackendProtocol: strings.ToUpper(backend)}
	}
}

func gkeIngressAppProtocolsAnnotation(annotations map[string]string) (string, bool) {
	// Match upstream ingress-gce precedence: legacy key first, then cloud.google.com key.
	if raw, ok := annotations["service.alpha.kubernetes.io/app-protocols"]; ok {
		return raw, true
	}
	if raw, ok := annotations["cloud.google.com/app-protocols"]; ok {
		return raw, true
	}
	return "", false
}

func gkeIngressProtocol(service corev1.Service, ref ingressServiceRef) routeProtocolInfo {
	port, hasPort := servicePortForBackendRef(service, ref.portName, ref.portNumber)
	if !hasPort || !servicePortIsTCP(port) {
		return routeProtocolInfo{}
	}
	if rawAnnotation, exists := gkeIngressAppProtocolsAnnotation(service.Annotations); exists {
		trimmed := strings.TrimSpace(rawAnnotation)
		if trimmed == "" {
			return routeProtocolInfo{}
		}
		var protocols map[string]*string
		if err := json.Unmarshal([]byte(trimmed), &protocols); err != nil || protocols == nil {
			return routeProtocolInfo{}
		}
		// Match port.Name including "" for unnamed Service ports (e.g. {"":"HTTP2"}).
		if rawPtr, ok := protocols[port.Name]; ok {
			if rawPtr == nil || strings.TrimSpace(*rawPtr) == "" {
				return routeProtocolInfo{}
			}
			switch strings.ToUpper(strings.TrimSpace(*rawPtr)) {
			case "HTTP":
				return protocolInfo("", "HTTP", "HTTP1")
			case "HTTPS":
				return protocolInfo("", "HTTPS", "HTTP1")
			case "HTTP2":
				// Native GKE Ingress HTTP/2 backend services require TLS.
				return protocolInfo("", "HTTPS", "HTTP2")
			default:
				return routeProtocolInfo{}
			}
		}
	}
	return protocolInfo("", "HTTP", "HTTP1")
}

func gkeGatewayProtocol(routeKind string, service corev1.Service, portNumber int32, tlsPolicies map[serviceKey]map[string]struct{}) routeProtocolInfo {
	if routeKind != "HTTPRoute" && routeKind != "GRPCRoute" {
		return routeProtocolInfo{}
	}
	if portNumber == 0 {
		return routeProtocolInfo{}
	}
	port, hasPort := servicePortForBackendRef(service, "", portNumber)
	if !hasPort || !servicePortIsTCP(port) {
		return routeProtocolInfo{}
	}
	raw := ""
	if port.AppProtocol != nil {
		raw = strings.TrimSpace(*port.AppProtocol)
	}
	hasBackendTLSPolicy := false
	if sections, ok := tlsPolicies[serviceKey{namespace: service.Namespace, name: service.Name}]; ok {
		if _, all := sections[""]; all {
			hasBackendTLSPolicy = true
		} else if port.Name != "" {
			_, hasBackendTLSPolicy = sections[port.Name]
		}
	}
	if routeKind == "GRPCRoute" {
		switch strings.ToLower(raw) {
		case "":
			if hasBackendTLSPolicy {
				return protocolInfo("", "HTTPS", "GRPC")
			}
			// Preserve route-kind GRPC/h2 without assuming cleartext vs TLS when unconfigured.
			return routeProtocolInfo{}
		case "http", "kubernetes.io/h2c":
			if hasBackendTLSPolicy {
				return protocolInfo("", "HTTPS", "GRPC")
			}
			return protocolInfo("", "HTTP", "GRPC")
		case "https", "http2":
			return protocolInfo("", "HTTPS", "GRPC")
		default:
			return routeProtocolInfo{}
		}
	}
	// Documented GKE Gateway appProtocol values: HTTP, HTTPS, HTTP2, kubernetes.io/h2c.
	switch strings.ToLower(raw) {
	case "", "http":
		if hasBackendTLSPolicy {
			return protocolInfo("", "HTTPS", "HTTP1")
		}
		return protocolInfo("", "HTTP", "HTTP1")
	case "https":
		return protocolInfo("", "HTTPS", "HTTP1")
	case "http2":
		return protocolInfo("", "HTTPS", "HTTP2")
	case "kubernetes.io/h2c":
		if hasBackendTLSPolicy {
			return protocolInfo("", "HTTPS", "HTTP2")
		}
		return protocolInfo("", "HTTP", "HTTP2")
	default:
		return routeProtocolInfo{}
	}
}

func gatewayRouteProtocol(kind string) routeProtocolInfo {
	switch kind {
	case "GRPCRoute":
		return protocolInfo("", "", "GRPC")
	default:
		return routeProtocolInfo{}
	}
}

func serviceRouteMetadata(svc corev1.Service, kind string) []model.RouteMetadata {
	if len(svc.Spec.Ports) == 0 {
		return []model.RouteMetadata{{
			Kind:           kind,
			Namespace:      svc.Namespace,
			Name:           svc.Name,
			LoadBalancerIP: serviceLBAddress(svc),
		}}
	}
	routes := make([]model.RouteMetadata, 0, len(svc.Spec.Ports))
	for _, port := range svc.Spec.Ports {
		metadata := model.RouteMetadata{
			Kind:           kind,
			Namespace:      svc.Namespace,
			Name:           svc.Name,
			LoadBalancerIP: serviceLBAddress(svc),
		}
		applyBackendServicePort(&metadata, port)
		routes = append(routes, metadata)
	}
	backendProtocol := strings.TrimSpace(svc.Annotations["service.beta.kubernetes.io/aws-load-balancer-backend-protocol"])
	alpnPolicy := strings.TrimSpace(svc.Annotations["service.beta.kubernetes.io/aws-load-balancer-alpn-policy"])
	for i := range routes {
		if backendProtocol != "" {
			applyRouteProtocol(&routes[i], protocolInfo("", backendProtocol, ""))
		}
		if alpnPolicy != "" {
			applyRouteProtocol(&routes[i], routeProtocolInfo{
				ALPNPolicy: alpnPolicy,
				ALPN:       alpnForPolicy(alpnPolicy),
			})
		}
	}
	return routes
}

func applyServicePortMetadata(metadata *model.RouteMetadata, service corev1.Service, portName string, portNumber int32) {
	port, ok := servicePortForBackendRef(service, portName, portNumber)
	if !ok {
		return
	}
	applyBackendServicePort(metadata, port)
}

func servicePortForBackendRef(service corev1.Service, portName string, portNumber int32) (corev1.ServicePort, bool) {
	if portName != "" {
		for _, port := range service.Spec.Ports {
			if port.Name == portName {
				return port, true
			}
		}
		return corev1.ServicePort{}, false
	}
	if portNumber != 0 {
		for _, port := range service.Spec.Ports {
			if port.Port == portNumber {
				return port, true
			}
		}
		return corev1.ServicePort{}, false
	}
	if len(service.Spec.Ports) == 1 {
		return service.Spec.Ports[0], true
	}
	return corev1.ServicePort{}, false
}

func applyBackendServicePort(metadata *model.RouteMetadata, port corev1.ServicePort) {
	metadata.BackendServicePort = port.Port
	metadata.BackendServicePortName = port.Name
	metadata.BackendServicePortProtocol = string(port.Protocol)
	if metadata.BackendServicePortProtocol == "" {
		metadata.BackendServicePortProtocol = string(corev1.ProtocolTCP)
	}
	metadata.BackendTargetPort = serviceTargetPort(port)
	if port.AppProtocol != nil {
		metadata.BackendAppProtocol = strings.TrimSpace(*port.AppProtocol)
	}
}

func serviceTargetPort(port corev1.ServicePort) string {
	if port.TargetPort.StrVal != "" || port.TargetPort.IntVal != 0 {
		return port.TargetPort.String()
	}
	if port.Port != 0 {
		return fmt.Sprint(port.Port)
	}
	return ""
}

func protocolInfo(frontend, backend, version string) routeProtocolInfo {
	info := routeProtocolInfo{
		FrontendProtocol:       normalizeProtocol(frontend),
		BackendProtocol:        normalizeProtocol(backend),
		BackendProtocolVersion: normalizeProtocol(version),
	}
	if info.BackendProtocol == "HTTPS" || info.BackendProtocol == "TLS" || strings.EqualFold(backend, "ssl") {
		info.BackendTLS = true
	}
	if len(info.ALPN) == 0 {
		info.ALPN = alpnForProtocolVersion(info.BackendProtocolVersion)
	}
	return info
}

func normalizeProtocol(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	switch strings.ToLower(value) {
	case "grpc":
		return "GRPC"
	case "http1", "http/1.1":
		return "HTTP1"
	case "http2", "h2", "http/2":
		return "HTTP2"
	case "https", "ssl", "tls":
		return strings.ToUpper(value)
	default:
		return strings.ToUpper(value)
	}
}

func alpnForProtocolVersion(version string) []string {
	switch normalizeProtocol(version) {
	case "GRPC", "HTTP2":
		return []string{"h2"}
	case "HTTP1":
		return []string{"http/1.1"}
	default:
		return nil
	}
}

func alpnForPolicy(policy string) []string {
	switch normalizeProtocol(policy) {
	case "HTTP1ONLY":
		return []string{"http/1.1"}
	case "HTTP2ONLY":
		return []string{"h2"}
	case "HTTP2OPTIONAL", "HTTP2PREFERRED":
		return []string{"h2", "http/1.1"}
	default:
		return nil
	}
}

func applyRouteProtocol(metadata *model.RouteMetadata, info routeProtocolInfo) {
	if info.FrontendProtocol != "" {
		metadata.FrontendProtocol = info.FrontendProtocol
	}
	if info.BackendProtocol != "" {
		metadata.BackendProtocol = info.BackendProtocol
	}
	if info.BackendProtocolVersion != "" {
		metadata.BackendProtocolVersion = info.BackendProtocolVersion
	}
	if info.BackendTLS {
		metadata.BackendTLS = true
	}
	if info.TLSPassthrough {
		metadata.TLSPassthrough = true
	}
	if len(info.ALPN) > 0 {
		metadata.ALPN = append([]string(nil), info.ALPN...)
	}
	if info.ALPNPolicy != "" {
		metadata.ALPNPolicy = info.ALPNPolicy
	}
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func gatewayRoutePaths(rule map[string]any) []model.RoutePath {
	var paths []model.RoutePath
	matches, _ := rule["matches"].([]any)
	for _, item := range matches {
		match, ok := item.(map[string]any)
		if !ok {
			continue
		}
		pathMatch, ok := match["path"].(map[string]any)
		if !ok {
			continue
		}
		paths = append(paths, model.RoutePath{
			Type:  stringField(pathMatch, "type"),
			Value: stringField(pathMatch, "value"),
		})
	}
	return paths
}

func gatewayRouteHeaders(rule map[string]any) []model.RouteHeader {
	var headers []model.RouteHeader
	matches, _ := rule["matches"].([]any)
	for _, item := range matches {
		match, ok := item.(map[string]any)
		if !ok {
			continue
		}
		headerMatches, _ := match["headers"].([]any)
		for _, headerItem := range headerMatches {
			header, ok := headerItem.(map[string]any)
			if !ok {
				continue
			}
			headers = append(headers, model.RouteHeader{
				Type:  stringField(header, "type"),
				Name:  stringField(header, "name"),
				Value: stringField(header, "value"),
			})
		}
	}
	return headers
}

func gatewayRouteRewrites(rule map[string]any) []model.RouteRewrite {
	var rewrites []model.RouteRewrite
	filters, _ := rule["filters"].([]any)
	for _, item := range filters {
		filter, ok := item.(map[string]any)
		if !ok {
			continue
		}
		switch stringField(filter, "type") {
		case "URLRewrite":
			urlRewrite, _ := filter["urlRewrite"].(map[string]any)
			rewrite := model.RouteRewrite{HostnameReplace: stringField(urlRewrite, "hostname")}
			pathRewrite, _ := urlRewrite["path"].(map[string]any)
			switch stringField(pathRewrite, "type") {
			case "ReplaceFullPath":
				rewrite.PathReplaceFullPath = stringField(pathRewrite, "replaceFullPath")
			case "ReplacePrefixMatch":
				rewrite.PathReplacePrefixMatch = stringField(pathRewrite, "replacePrefixMatch")
			}
			rewrites = append(rewrites, rewrite)
		case "RequestRedirect":
			redirect, _ := filter["requestRedirect"].(map[string]any)
			rewrites = append(rewrites, model.RouteRewrite{
				RequestRedirectHostname:   stringField(redirect, "hostname"),
				RequestRedirectPath:       stringField(redirect, "path"),
				RequestRedirectPrefix:     stringField(redirect, "prefix"),
				RequestRedirectScheme:     stringField(redirect, "scheme"),
				RequestRedirectStatusCode: int32Field(redirect, "statusCode"),
			})
		}
	}
	return rewrites
}

func stringSlice(object map[string]any, fields ...string) []string {
	items, _, _ := unstructured.NestedSlice(object, fields...)
	values := make([]string, 0, len(items))
	for _, item := range items {
		if value, ok := item.(string); ok && value != "" {
			values = append(values, value)
		}
	}
	return values
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	value, _ := m[key].(string)
	return value
}

func int32Field(m map[string]any, key string) int32 {
	if m == nil {
		return 0
	}
	switch value := m[key].(type) {
	case int64:
		return int32(value)
	case int32:
		return value
	case int:
		return int32(value)
	case float64:
		return int32(value)
	default:
		return 0
	}
}

func applyWorkloadExposure(result map[model.ResourceRef]model.Exposure, resource model.ResourceInventory, exposure model.Exposure) {
	for _, image := range resource.Images {
		ref := resource.Resource
		ref.ContainerName = image.Name
		ref.ContainerType = image.ContainerType
		ref.RestartPolicy = image.RestartPolicy

		containerExposure := cloneExposure(exposure)
		switch {
		case image.ContainerType == "initContainer" && image.RestartPolicy != "Always":
			containerExposure.InternetAccessible = false
			if containerExposure.Protection != nil && !containerExposure.Protection.Enabled {
				containerExposure.Protection = nil
			}
			containerExposure.Evidence = append(containerExposure.Evidence,
				fmt.Sprintf("init container %s/%s/%s is not internet accessible because restartPolicy is not Always", resource.Resource.Namespace, resource.Resource.Name, image.Name))
		case image.ContainerType == "initContainer" && image.RestartPolicy == "Always":
			containerExposure.Evidence = append(containerExposure.Evidence,
				fmt.Sprintf("sidecar init container %s/%s/%s inherits exposure because restartPolicy is Always", resource.Resource.Namespace, resource.Resource.Name, image.Name))
		}
		mergeExposure(result, ref, containerExposure)
	}
}

// analyzeServiceExposure marks workloads fronted directly by an externally-scoped
// Service. A type=LoadBalancer Service with a provisioned external address and no
// internal-scheme annotation directly exposes the pods it selects -- this is how
// ingress/gateway controller pods (Traefik, ingress-nginx, Envoy gateways) and any
// directly-LB-published app become internet-reachable, independent of any Ingress
// or Gateway resource. A NodePort Service is recorded as an advisory only: it is
// reachable on node IPs, but whether that is internet-reachable depends on the
// nodes having public IPs and permissive firewall/security-group rules, which is
// not determinable from the cluster -- so it is deliberately NOT counted as
// internet-reachable (it does not inflate IRV or the remediation deadline).
func analyzeServiceExposure(services []corev1.Service, declared bool, negativeOverrides map[string]struct{}) routeAnalysis {
	out := routeAnalysis{}
	for _, svc := range services {
		key := serviceKey{namespace: svc.Namespace, name: svc.Name}
		// An explicit operator label on the Service wins over type-based inference (and
		// over nodePortReachableLabel): it covers ingress controller pods or standalone-NEG
		// apps whose external LB is provisioned outside the cluster.
		if ex, ok := serviceLabelExposure(svc); ok {
			out.exposures = append(out.exposures, ex)
			continue
		}
		if len(svc.Spec.ExternalIPs) > 0 {
			out.markUnresolved(key)
			out.markActiveBypass(key)
		}
		serviceID := svc.Namespace + "/" + svc.Name
		if _, ok := negativeOverrides[serviceID]; ok {
			overrideEx := serviceExposure{
				serviceNamespace: svc.Namespace,
				serviceName:      svc.Name,
				exposure: model.Exposure{
					InternetAccessible: false,
					RouteKind:          "Service",
					RouteName:          svc.Name,
					Routes:             serviceRouteMetadata(svc, "Service"),
					Evidence: []string{fmt.Sprintf(
						"Service %s declared not internet-reachable by cluster ConfigMap %s",
						serviceID, ConfigKeyNotInternetAccessibleServices)},
				},
			}
			out.exposures = append(out.exposures, overrideEx)
			if out.serviceNegativeOverrides == nil {
				out.serviceNegativeOverrides = map[serviceKey]serviceExposure{}
			}
			out.serviceNegativeOverrides[key] = overrideEx
			continue
		}
		if negInfo, ok := standaloneNEGPorts(svc); ok {
			out.markStandaloneNEG(key, negInfo)
		}
		switch svc.Spec.Type {
		case corev1.ServiceTypeLoadBalancer:
			if !declared && !serviceHasLoadBalancerAddress(svc) {
				out.markUnresolved(key)
				continue // load balancer not provisioned yet
			}
			if internal, reason := serviceInternalLB(svc); internal {
				if !declared && !internalLBStatusCorroborates(svc) {
					out.markUnresolved(key)
					out.markActiveBypass(key)
					continue
				}
				out.internalCandidates = append(out.internalCandidates, serviceExposure{
					serviceNamespace: svc.Namespace,
					serviceName:      svc.Name,
					exposure: model.Exposure{
						InternetAccessible: false,
						AssessmentStatus:   "assessed",
						AssessmentBasis:    "observed",
						Provider:           lbProvider(svc),
						RouteKind:          "Service/LoadBalancer",
						RouteName:          svc.Name,
						Routes:             serviceRouteMetadata(svc, "Service/LoadBalancer"),
						Evidence: []string{fmt.Sprintf(
							"Service %s/%s is type=LoadBalancer (%s)",
							svc.Namespace, svc.Name, reason)},
					},
				})
				continue // internal-scheme load balancer is not internet-reachable
			}
			evidence := fmt.Sprintf(
				"Service %s/%s is type=LoadBalancer with a provisioned external address (%s); the pods it selects are directly internet-reachable",
				svc.Namespace, svc.Name, serviceLBAddress(svc))
			if declared {
				evidence = fmt.Sprintf(
					"Service %s/%s declares type=LoadBalancer without an internal-scheme annotation; it is intended to expose the pods it selects",
					svc.Namespace, svc.Name)
			}
			out.exposures = append(out.exposures, serviceExposure{
				serviceNamespace: svc.Namespace,
				serviceName:      svc.Name,
				exposure: model.Exposure{
					InternetAccessible: true,
					Provider:           lbProvider(svc),
					RouteKind:          "Service/LoadBalancer",
					RouteName:          svc.Name,
					Routes:             serviceRouteMetadata(svc, "Service/LoadBalancer"),
					Evidence:           []string{evidence},
				},
			})
		case corev1.ServiceTypeNodePort:
			out.exposures = append(out.exposures, nodePortExposure(svc))
		}
	}
	return out
}

// internalLBStatusCorroborates checks that every provisioned LoadBalancer
// status ingress entry is consistent with an internal load balancer (a private
// IP or an AWS internal-* hostname). This prevents an ignored cloud annotation
// on an in-tree or third-party external LB from producing an observed negative.
func internalLBStatusCorroborates(svc corev1.Service) bool {
	if len(svc.Status.LoadBalancer.Ingress) == 0 {
		return false
	}
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	hasAddress := false
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ipStr := strings.TrimSpace(ing.IP); ipStr != "" {
			hasAddress = true
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				return false
			}
			addr = addr.Unmap()
			if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !cgnat.Contains(addr) {
				return false
			}
		}
		if host := strings.ToLower(strings.TrimSpace(ing.Hostname)); host != "" {
			hasAddress = true
			if !strings.HasPrefix(host, "internal-") {
				return false
			}
		}
	}
	return hasAddress
}

// standaloneNEGPorts extracts the exposed_ports declared in a Service's
// cloud.google.com/neg annotation. GKE Gateway/Ingress controllers populate
// exposed_ports automatically for attached backend Services, while standalone
// NEGs attached to external load balancers outside Kubernetes leave ports
// uncovered by any in-cluster GKE route.
func standaloneNEGPorts(svc corev1.Service) (standaloneNEGInfo, bool) {
	raw := strings.TrimSpace(svc.Annotations["cloud.google.com/neg"])
	if raw == "" {
		return standaloneNEGInfo{}, false
	}
	var parsed struct {
		ExposedPorts map[string]any `json:"exposed_ports"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return standaloneNEGInfo{}, false
	}
	if len(parsed.ExposedPorts) == 0 {
		return standaloneNEGInfo{}, false
	}
	var info standaloneNEGInfo
	for portStr := range parsed.ExposedPorts {
		portNum, err := strconv.ParseInt(strings.TrimSpace(portStr), 10, 32)
		if err != nil || portNum <= 0 {
			info.hasInvalidPort = true
			continue
		}
		info.ports = append(info.ports, int32(portNum))
	}
	return info, true
}

func coveredGKENEGPorts(analysis routeAnalysis) map[serviceKey]map[int32]bool {
	covered := map[serviceKey]map[int32]bool{}
	record := func(items []serviceExposure) {
		for _, item := range items {
			if item.exposure.Provider != "gke" {
				continue
			}
			if item.exposure.RouteKind != "Ingress" && !isGatewayRouteKind(item.exposure.RouteKind) {
				continue
			}
			key := serviceKey{namespace: item.serviceNamespace, name: item.serviceName}
			for _, route := range item.exposure.Routes {
				if route.BackendServicePort <= 0 {
					continue
				}
				if covered[key] == nil {
					covered[key] = map[int32]bool{}
				}
				covered[key][route.BackendServicePort] = true
			}
		}
	}
	record(analysis.exposures)
	record(analysis.internalCandidates)
	return covered
}

func standaloneNEGHasUncoveredPort(info standaloneNEGInfo, coveredPorts map[int32]bool) bool {
	if info.hasInvalidPort || len(info.ports) == 0 {
		return true
	}
	for _, port := range info.ports {
		if !coveredPorts[port] {
			return true
		}
	}
	return false
}

// nodePortReachableLabel lets an operator declare whether a NodePort Service is
// actually internet-reachable (true) or not (false), since the cluster alone can't
// determine it. When absent, the Service is treated as an unverified advisory.
const nodePortReachableLabel = "vdr.fedramp.io/internet-reachable-nodePort"

// internetReachableLabel lets an operator declare reachability for cases the cluster
// can't infer on its own — e.g. an app behind ingress-nginx whose external L7 load
// balancer is built outside Kubernetes (standalone NEG / Terraform). It is honored on
// two object kinds:
//   - an IngressClass: every Ingress using that class is treated as public ("true") or
//     forced not-public ("false", wins even over a built-in public class like gce).
//   - a Service of any type: its selected workloads are forced reachable ("true") or
//     not-reachable ("false", suppresses even a type=LoadBalancer external address).
//
// On a Service it takes precedence over nodePortReachableLabel when both are present.
//
// This is strictly for load balancers managed OUTSIDE Kubernetes. It is an unverifiable,
// operator-asserted override that can drift from the real edge (e.g. the external LB is
// removed or re-scoped internal/external without the label following), so it is inherently
// brittle. Prefer letting Kubernetes own the load balancer (native gce Ingress, Gateway,
// or type=LoadBalancer Service) so reachability is inferred from cluster state instead.
const internetReachableLabel = "vdr.fedramp.io/internet-reachable"

// ConfigKeyInternetAccessibleIngressClasses and ConfigKeyInternetAccessibleGatewayClasses
// are the cluster ConfigMap (fedramp-vdr-trivy/vdr-fedramp) data keys an operator uses to declare
// Ingress/Gateway class names as internet-reachable centrally, instead of labeling each
// resource (which is brittle when labels are sprayed by a Helm chart onto undesired
// resources, or reverted by a managed reconciler). A class named here is treated exactly
// like internetReachableLabel=true. Each value is a list of class names: a YAML list, or a
// newline- or comma-separated string.
const (
	ConfigKeyInternetAccessibleIngressClasses    = "internetAccessibleIngressClasses"
	ConfigKeyInternetAccessibleGatewayClasses    = "internetAccessibleGatewayClasses"
	ConfigKeyNotInternetAccessibleIngressClasses = "notInternetAccessibleIngressClasses"
	ConfigKeyNotInternetAccessibleGatewayClasses = "notInternetAccessibleGatewayClasses"
	ConfigKeyNotInternetAccessibleServices       = "notInternetAccessibleServices"
)

// ClassOverridesFromConfigMap extracts the operator-declared internet-reachable and
// not-internet-reachable Ingress and Gateway class names from cluster ConfigMap data.
func ClassOverridesFromConfigMap(data map[string]string) (ingress, gateway, notIngress, notGateway, notServices, conflicts []string) {
	ingress = parseClassList(data[ConfigKeyInternetAccessibleIngressClasses])
	gateway = parseClassList(data[ConfigKeyInternetAccessibleGatewayClasses])
	notIngress, ingressConflicts := positiveWinsClassConflicts(
		"IngressClass", ConfigKeyInternetAccessibleIngressClasses,
		ConfigKeyNotInternetAccessibleIngressClasses, ingress,
		parseClassList(data[ConfigKeyNotInternetAccessibleIngressClasses]))
	notGateway, gatewayConflicts := positiveWinsClassConflicts(
		"GatewayClass", ConfigKeyInternetAccessibleGatewayClasses,
		ConfigKeyNotInternetAccessibleGatewayClasses, gateway,
		parseClassList(data[ConfigKeyNotInternetAccessibleGatewayClasses]))
	notServices = parseClassList(data[ConfigKeyNotInternetAccessibleServices])
	conflicts = append(ingressConflicts, gatewayConflicts...)
	return
}

func positiveWinsClassConflicts(kind, positiveKey, negativeKey string, positive, negative []string) ([]string, []string) {
	positiveSet := stringSet(positive)
	filtered := make([]string, 0, len(negative))
	var conflicts []string
	for _, name := range negative {
		if _, exists := positiveSet[name]; exists {
			conflicts = append(conflicts, fmt.Sprintf(
				"reachability conflict: %s %q appears in both %s and %s; treating it as internet-accessible",
				kind, name, positiveKey, negativeKey))
			continue
		}
		filtered = append(filtered, name)
	}
	return filtered, conflicts
}

// parseClassList parses a class-name list from a ConfigMap string value. It accepts a YAML
// list ("- nginx") as well as a newline- or comma-separated string ("nginx, traefik"),
// trimming whitespace and dropping blanks and duplicates.
func parseClassList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var items []string
	if err := yaml.Unmarshal([]byte(raw), &items); err != nil || len(items) == 0 {
		// Not a YAML sequence (e.g. a bare scalar or comma-separated string): split manually.
		items = strings.FieldsFunc(raw, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ','
		})
	}
	seen := map[string]struct{}{}
	var result []string
	for _, item := range items {
		name := strings.TrimSpace(item)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		result = append(result, name)
	}
	return result
}

// stringSet builds a lookup set from a slice of strings, skipping blanks.
func stringSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item == "" {
			continue
		}
		set[item] = struct{}{}
	}
	return set
}

func containsStringSet(set map[string]struct{}, value string) bool {
	_, ok := set[value]
	return ok
}

// parseReachableLabel parses a boolean reachability label value. ok is false when the
// label is absent or unparseable, in which case the caller falls back to inference.
func parseReachableLabel(labels map[string]string, key string) (value bool, ok bool) {
	raw, present := labels[key]
	if !present {
		return false, false
	}
	b, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, false
	}
	return b, true
}

// serviceLabelExposure returns an exposure derived from an explicit
// internetReachableLabel on the Service, and ok=false when the label is absent or
// unparseable (the caller then falls back to type-based inference).
func serviceLabelExposure(svc corev1.Service) (serviceExposure, bool) {
	reachable, set := parseReachableLabel(svc.Labels, internetReachableLabel)
	if !set {
		return serviceExposure{}, false
	}
	ex := model.Exposure{InternetAccessible: reachable, RouteKind: "Service", RouteName: svc.Name, Routes: serviceRouteMetadata(svc, "Service")}
	if reachable {
		ex.Evidence = []string{fmt.Sprintf(
			"Service %s/%s explicitly marked internet-reachable by label %s=true.",
			svc.Namespace, svc.Name, internetReachableLabel)}
	} else {
		ex.Evidence = []string{fmt.Sprintf(
			"Service %s/%s explicitly marked not internet-reachable by label %s=false.",
			svc.Namespace, svc.Name, internetReachableLabel)}
	}
	return serviceExposure{serviceNamespace: svc.Namespace, serviceName: svc.Name, exposure: ex}, true
}

func nodePortExposure(svc corev1.Service) serviceExposure {
	ports := nodePortList(svc)
	ex := model.Exposure{RouteKind: "Service/NodePort", RouteName: svc.Name, Routes: serviceRouteMetadata(svc, "Service/NodePort")}
	if val, ok := svc.Labels[nodePortReachableLabel]; ok {
		if b, err := strconv.ParseBool(strings.TrimSpace(val)); err == nil {
			ex.InternetAccessible = b
			ex.AssessmentStatus = "assessed"
			ex.AssessmentBasis = "attested"
			if b {
				ex.Evidence = []string{fmt.Sprintf(
					"Service %s/%s is type=NodePort (%s), explicitly marked internet-reachable by label %s=true.",
					svc.Namespace, svc.Name, ports, nodePortReachableLabel)}
			} else {
				ex.Evidence = []string{
					fmt.Sprintf(
						"Service %s/%s is type=NodePort (%s), explicitly marked not internet-reachable by label %s=false.",
						svc.Namespace, svc.Name, ports, nodePortReachableLabel),
					fmt.Sprintf("justification: Service %s/%s explicitly labeled %s=false.", svc.Namespace, svc.Name, nodePortReachableLabel),
				}
			}
			return serviceExposure{serviceNamespace: svc.Namespace, serviceName: svc.Name, exposure: ex}
		}
	}
	// Missing or unparseable label: unverified, not counted as internet-reachable.
	ex.InternetAccessible = false
	ex.AssessmentStatus = "unassessed"
	ex.Evidence = []string{fmt.Sprintf(
		"Service %s/%s is type=NodePort (%s); node-IP reachability is unverified and is NOT counted as internet-reachable. Set label %s: \"true\" or \"false\" on the Service to classify it (true if the nodes are internet-facing with the node port reachable).",
		svc.Namespace, svc.Name, ports, nodePortReachableLabel)}
	return serviceExposure{serviceNamespace: svc.Namespace, serviceName: svc.Name, exposure: ex}
}

func serviceHasLoadBalancerAddress(svc corev1.Service) bool {
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ing.IP != "" || ing.Hostname != "" {
			return true
		}
	}
	return false
}

func serviceLBAddress(svc corev1.Service) string {
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ing.Hostname != "" {
			return ing.Hostname
		}
		if ing.IP != "" {
			return ing.IP
		}
	}
	return "external"
}

// serviceInternalLB reports whether a type=LoadBalancer Service is scoped to an
// internal (non-internet) load balancer, via the well-known per-cloud annotations.
func serviceInternalLB(svc corev1.Service) (bool, string) {
	get := func(k string) string { return strings.ToLower(strings.TrimSpace(svc.Annotations[k])) }
	switch {
	case get("networking.gke.io/load-balancer-type") == "internal":
		return true, "GKE internal load balancer"
	case get("cloud.google.com/load-balancer-type") == "internal":
		return true, "GKE (legacy) internal load balancer"
	case get("service.beta.kubernetes.io/aws-load-balancer-scheme") == "internal":
		return true, "AWS internal load balancer"
	case get("service.beta.kubernetes.io/aws-load-balancer-internal") == "true",
		get("service.beta.kubernetes.io/aws-load-balancer-internal") == "0.0.0.0/0":
		return true, "AWS (legacy) internal load balancer"
	case get("service.beta.kubernetes.io/azure-load-balancer-internal") == "true":
		return true, "Azure internal load balancer"
	}
	return false, ""
}

func lbProvider(svc corev1.Service) string {
	for k := range svc.Annotations {
		switch {
		case strings.Contains(k, "aws-load-balancer"):
			return "aws"
		case strings.Contains(k, "gke.io"), strings.Contains(k, "cloud.google.com"):
			return "gcp"
		case strings.Contains(k, "azure-load-balancer"):
			return "azure"
		}
	}
	return ""
}

func nodePortList(svc corev1.Service) string {
	var ports []string
	for _, p := range svc.Spec.Ports {
		if p.NodePort != 0 {
			ports = append(ports, fmt.Sprintf("%d", p.NodePort))
		}
	}
	if len(ports) == 0 {
		return "node ports"
	}
	return "node ports " + strings.Join(ports, ",")
}

func mergeExposure(result map[model.ResourceRef]model.Exposure, ref model.ResourceRef, exposure model.Exposure) {
	existing, ok := result[ref]
	if !ok {
		result[ref] = cloneExposure(exposure)
		return
	}
	if existing.InternetAccessible {
		if exposure.InternetAccessible {
			mergeRoutesAndEvidence(&existing, exposure)
			// Fail closed across multiple public routes: SecurityPolicy survives
			// only when every merged public route carries a SecurityPolicy.
			if existing.Protection != nil && existing.Protection.SecurityPolicy != nil {
				if exposure.Protection == nil || exposure.Protection.SecurityPolicy == nil {
					existing.Protection = stripSecurityPolicy(existing.Protection)
				}
			}
			result[ref] = existing
		}
		return
	}
	if exposure.InternetAccessible {
		result[ref] = cloneExposure(exposure)
		return
	}
	existingAuth := existing.Protection != nil && existing.Protection.Enabled
	newAuth := exposure.Protection != nil && exposure.Protection.Enabled
	if !existingAuth && newAuth {
		result[ref] = cloneExposure(exposure)
		return
	}
	if existingAuth && newAuth {
		mergeRoutesAndEvidence(&existing, exposure)
		if existing.Protection.SecurityPolicy != nil {
			if exposure.Protection == nil || exposure.Protection.SecurityPolicy == nil {
				existing.Protection = stripSecurityPolicy(existing.Protection)
			}
		}
		result[ref] = existing
	}
}

func mergeRoutesAndEvidence(existing *model.Exposure, incoming model.Exposure) {
	seenRoutes := map[string]struct{}{}
	for _, r := range existing.Routes {
		seenRoutes[routeMetadataDedupKey(r)] = struct{}{}
	}
	for _, r := range incoming.Routes {
		key := routeMetadataDedupKey(r)
		if _, dup := seenRoutes[key]; dup {
			continue
		}
		seenRoutes[key] = struct{}{}
		existing.Routes = append(existing.Routes, cloneRouteMetadata(r))
	}
	for _, ev := range incoming.Evidence {
		existing.Evidence = appendUnique(existing.Evidence, ev)
	}
}

func stripSecurityPolicy(protection *model.AccessProtection) *model.AccessProtection {
	if protection == nil || protection.SecurityPolicy == nil {
		return protection
	}
	copied := copyProtection(*protection)
	copied.SecurityPolicy = nil
	if !copied.Enabled && copied.Type == "" {
		return nil
	}
	return copied
}

func cloneExposure(exposure model.Exposure) model.Exposure {
	clone := exposure
	if len(exposure.Evidence) > 0 {
		clone.Evidence = append([]string(nil), exposure.Evidence...)
	}
	if len(exposure.Routes) > 0 {
		clone.Routes = make([]model.RouteMetadata, len(exposure.Routes))
		for i, r := range exposure.Routes {
			clone.Routes[i] = cloneRouteMetadata(r)
		}
	}
	if exposure.Protection != nil {
		clone.Protection = copyProtection(*exposure.Protection)
	}
	return clone
}

func cloneRouteMetadata(r model.RouteMetadata) model.RouteMetadata {
	clone := r
	if len(r.Hostnames) > 0 {
		clone.Hostnames = append([]string(nil), r.Hostnames...)
	}
	if len(r.Paths) > 0 {
		clone.Paths = append([]model.RoutePath(nil), r.Paths...)
	}
	if len(r.Headers) > 0 {
		clone.Headers = append([]model.RouteHeader(nil), r.Headers...)
	}
	if len(r.Rewrites) > 0 {
		clone.Rewrites = append([]model.RouteRewrite(nil), r.Rewrites...)
	}
	if len(r.ALPN) > 0 {
		clone.ALPN = append([]string(nil), r.ALPN...)
	}
	return clone
}

func copyProtection(protection model.AccessProtection) *model.AccessProtection {
	copied := protection
	if protection.SecurityPolicy != nil {
		sp := *protection.SecurityPolicy
		copied.SecurityPolicy = &sp
	}
	return &copied
}

func resourceSortKey(ref model.ResourceRef) string {
	return strings.Join([]string{ref.Namespace, ref.Kind, ref.Name}, "\x00")
}

type backendConfigAnnotation struct {
	Default string            `json:"default"`
	Ports   map[string]string `json:"ports"`
}

func backendConfigForServicePort(service corev1.Service, ref ingressServiceRef) []string {
	value := backendConfigAnnotationValue(service)
	if value == "" {
		return nil
	}
	var parsed backendConfigAnnotation
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	var names []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	if len(service.Spec.Ports) > 0 {
		for _, port := range service.Spec.Ports {
			if ref.portName != "" && port.Name != ref.portName {
				continue
			}
			if ref.portNumber != 0 && port.Port != ref.portNumber {
				continue
			}
			name := ""
			if port.Name != "" {
				name = strings.TrimSpace(parsed.Ports[port.Name])
			}
			if name == "" && port.Port != 0 {
				name = strings.TrimSpace(parsed.Ports[fmt.Sprint(port.Port)])
			}
			if name == "" {
				name = strings.TrimSpace(parsed.Default)
			}
			add(name)
		}
	} else {
		name := ""
		if ref.portName != "" {
			name = strings.TrimSpace(parsed.Ports[ref.portName])
		}
		if name == "" && ref.portNumber != 0 {
			name = strings.TrimSpace(parsed.Ports[fmt.Sprint(ref.portNumber)])
		}
		if name == "" {
			name = strings.TrimSpace(parsed.Default)
		}
		if name != "" {
			add(name)
		}
	}
	sort.Strings(names)
	return names
}

func backendConfigAnnotationValue(service corev1.Service) string {
	if value := service.Annotations["cloud.google.com/backend-config"]; value != "" {
		return value
	}
	return service.Annotations["beta.cloud.google.com/backend-config"]
}

func hasGroupKind(object unstructured.Unstructured, group, kind string) bool {
	return object.GetKind() == kind && hasAPIGroup(object, group)
}

func hasAPIGroup(object unstructured.Unstructured, group string) bool {
	return apiGroup(object.GetAPIVersion()) == group
}

func apiGroup(apiVersion string) string {
	group, _, found := strings.Cut(apiVersion, "/")
	if !found {
		return ""
	}
	return group
}
