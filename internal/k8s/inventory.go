package k8s

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/distribution/reference"
	"github.com/stackArmor/trivy-plugin-vdr/internal/diagnostics"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

type Options struct {
	Namespaces            []string
	ExcludeNamespaces     []string
	AllNamespaces         bool
	IncludeZeroDaemonSets bool
	// ClusterDefaultsOverride supplies the VDR SIP ConfigMap data from a local
	// manifest. When set, collection skips the in-cluster ConfigMap lookup.
	ClusterDefaultsOverride map[string]string
	// ClusterConfigMapNamespace/Name locate the cluster-wide FedRAMP metadata
	// ConfigMap (cluster default class / multi-agency). Defaults:
	// fedramp-vdr-trivy/vdr-fedramp.
	ClusterConfigMapNamespace string
	ClusterConfigMapName      string
}

const (
	defaultClusterConfigMapNamespace = "fedramp-vdr-trivy"
	defaultClusterConfigMapName      = "vdr-fedramp"
)

// InClusterContextName is the last-resort report identity when there is no
// kubeconfig context and no API server host to derive one from.
const InClusterContextName = "in-cluster"

type Collector struct {
	Client  kubernetes.Interface
	Dynamic dynamic.Interface
	// ContextName identifies the scanned environment in the report. It is never
	// empty: see ResolveContextName.
	ContextName string
	// KubeContext is the kubeconfig current-context verbatim, and is empty when
	// running in-cluster. It exists only for callers that pass a context name
	// through to the Trivy CLI, which requires a real kubectx; use ContextName
	// for anything that identifies the environment in output.
	KubeContext string
	// APIServer is the rest.Config Host the client talks to. Used only as
	// cloud-detection evidence (EKS/AKS control-plane hostnames).
	APIServer string
}

// ResolveContextName picks the identity recorded as Inventory.ContextName.
//
// ContextName names the scanned environment rather than strictly a kubectx --
// the other sources use synthetic values ("ecs", "image", "cloudrun/<project>",
// "helm:<chart>"). Guaranteeing it is non-empty for the Kubernetes source too
// means downstream consumers no longer silently degrade: without it, an
// in-cluster run produces a CycloneDX document with no root component (see
// internal/report/cyclonedx.go) and a compliance report with a blank cluster
// name.
//
// Precedence: an explicit --context-name, then the kubeconfig current-context,
// then the API server host, then a fixed constant.
func ResolveContextName(explicit, kubeContext, apiServerURL string) string {
	if name := strings.TrimSpace(explicit); name != "" {
		return name
	}
	if name := strings.TrimSpace(kubeContext); name != "" {
		return name
	}
	if host := apiServerHost(apiServerURL); host != "" {
		return InClusterContextName + "/" + host
	}
	return InClusterContextName
}

// apiServerHost reduces a rest.Config Host to a bare hostname, dropping any
// scheme, port, and path. Returns "" when nothing usable remains.
func apiServerHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "//") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// NewForCurrentContext builds a collector from the ambient Kubernetes
// configuration, falling back to in-cluster credentials when no kubeconfig is
// present. explicitContextName, when non-empty, overrides the report identity.
func NewForCurrentContext(explicitContextName string) (*Collector, string, error) {
	return NewForCurrentContextWithBundle(explicitContextName, nil)
}

// NewForCurrentContextWithBundle captures redacted API responses when enabled.
func NewForCurrentContextWithBundle(explicitContextName string, bundle *diagnostics.Bundle) (*Collector, string, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	rawConfig, err := loadingRules.Load()
	if err != nil {
		return nil, "", err
	}

	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		loadingRules,
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, "", err
	}

	if bundle != nil {
		// JSON supports structured redaction; protobuf bytes must never enter the archive.
		config.ContentType = "application/json"
		config.AcceptContentTypes = "application/json"
		config.Wrap(bundle.WrapTransport)
	}

	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, "", err
	}
	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, "", err
	}

	kubeContext := rawConfig.CurrentContext
	contextName := ResolveContextName(explicitContextName, kubeContext, config.Host)
	return &Collector{
		Client:      client,
		Dynamic:     dynamicClient,
		ContextName: contextName,
		KubeContext: kubeContext,
		APIServer:   config.Host,
	}, contextName, nil
}

func (c *Collector) Collect(ctx context.Context, opts Options) (*model.Inventory, error) {
	if c == nil || c.Client == nil {
		return nil, errors.New("kubernetes collector requires a client")
	}

	builder := inventoryBuilder{
		inventory: &model.Inventory{ContextName: c.ContextName},
		images:    map[string]*model.ImageInventory{},
	}

	namespaces, err := namespacesForCollection(opts)
	if err != nil {
		return nil, err
	}

	for _, namespace := range namespaces {
		if err := c.collectPods(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		if err := c.collectDeployments(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		if err := c.collectStatefulSets(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		if err := c.collectDaemonSets(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		if err := c.collectJobs(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		if err := c.collectCronJobs(ctx, namespace, opts, &builder); err != nil {
			return nil, err
		}
		// Namespace-scoped posture facts (NetworkPolicy selection, PDBs) are captured
		// read-only and best-effort: RBAC/API failures leave the fields unset rather
		// than failing the scan.
		c.collectNetworkPolicyPosture(ctx, namespace, opts, &builder)
		c.collectPodDisruptionBudgetPosture(ctx, namespace, opts, &builder)
	}

	// Namespace-level FedRAMP metadata and cluster-wide defaults are best-effort:
	// they enrich scoring but must not fail the scan if RBAC or the ConfigMap is
	// absent.
	c.collectNamespaceMetadata(ctx, opts, &builder)
	if opts.ClusterDefaultsOverride != nil {
		builder.inventory.ClusterDefaults = copyStringMap(opts.ClusterDefaultsOverride)
	} else {
		c.collectClusterDefaults(ctx, opts, &builder)
	}

	inventory := builder.finish()
	cloud, cloudWarnings := c.detectCloud(ctx)
	inventory.Cloud = cloud
	inventory.ClusterName = clusterNameFromKubeContext(c.KubeContext)
	inventory.Warnings = append(inventory.Warnings, cloudWarnings...)
	return inventory, nil
}

// collectNamespaceMetadata records each in-scope namespace's object labels so
// scoring can resolve namespace-level security-impact-profile, multi-agency,
// and Class metadata.
func (c *Collector) collectNamespaceMetadata(ctx context.Context, opts Options, builder *inventoryBuilder) {
	labels := map[string]map[string]string{}
	if opts.AllNamespaces || len(opts.Namespaces) == 0 {
		list, err := c.Client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			return
		}
		for _, ns := range list.Items {
			if isExcludedNamespace(ns.Name, opts.ExcludeNamespaces) {
				continue
			}
			if len(ns.Labels) > 0 {
				labels[ns.Name] = ns.Labels
			}
		}
	} else {
		for _, name := range opts.Namespaces {
			if isExcludedNamespace(name, opts.ExcludeNamespaces) {
				continue
			}
			ns, err := c.Client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				continue
			}
			if len(ns.Labels) > 0 {
				labels[ns.Name] = ns.Labels
			}
		}
	}
	if len(labels) > 0 {
		builder.inventory.Namespaces = labels
	}
}

// collectClusterDefaults reads the cluster-wide FedRAMP metadata ConfigMap
// (e.g. class, multiAgency). Best-effort: a missing ConfigMap is not an error.
func (c *Collector) collectClusterDefaults(ctx context.Context, opts Options, builder *inventoryBuilder) {
	nsName := opts.ClusterConfigMapNamespace
	if nsName == "" {
		nsName = defaultClusterConfigMapNamespace
	}
	cmName := opts.ClusterConfigMapName
	if cmName == "" {
		cmName = defaultClusterConfigMapName
	}
	cm, err := c.Client.CoreV1().ConfigMaps(nsName).Get(ctx, cmName, metav1.GetOptions{})
	if err != nil {
		builder.inventory.Warnings = append(builder.inventory.Warnings, fmt.Sprintf(
			"cluster FedRAMP ConfigMap %s/%s not read (%v); PAIN scoring uses built-in defaults (Class B, single-agency) and has no tenant security-impact-profile rules",
			nsName, cmName, err))
		return
	}
	if len(cm.Data) == 0 {
		builder.inventory.Warnings = append(builder.inventory.Warnings, fmt.Sprintf(
			"cluster FedRAMP ConfigMap %s/%s has no data; PAIN scoring uses built-in defaults (Class B, single-agency)",
			nsName, cmName))
		return
	}
	builder.inventory.ClusterDefaults = cm.Data
}

func isExcludedNamespace(namespace string, excluded []string) bool {
	if len(excluded) == 0 || namespace == "" {
		return false
	}
	for _, ex := range excluded {
		if namespace == ex {
			return true
		}
	}
	return false
}

func namespacesForCollection(opts Options) ([]string, error) {
	if len(opts.Namespaces) > 0 && opts.AllNamespaces {
		return nil, errors.New("cannot set namespaces with all-namespaces")
	}
	if len(opts.Namespaces) == 0 {
		if !opts.AllNamespaces {
			return nil, errors.New("namespace or all-namespaces is required")
		}
		return []string{metav1.NamespaceAll}, nil
	}

	seen := map[string]struct{}{}
	namespaces := make([]string, 0, len(opts.Namespaces))
	for _, namespace := range opts.Namespaces {
		if strings.TrimSpace(namespace) == "" {
			return nil, errors.New("namespace entries cannot be empty")
		}
		if isExcludedNamespace(namespace, opts.ExcludeNamespaces) {
			continue
		}
		if _, ok := seen[namespace]; ok {
			continue
		}
		seen[namespace] = struct{}{}
		namespaces = append(namespaces, namespace)
	}
	return namespaces, nil
}

// collectedControllerKinds are the controller kinds whose pod templates this
// collector already inventories. Pods owned by one of these are redundant and
// are skipped so each workload is counted once. A Deployment owns its pods via a
// ReplicaSet, and a CronJob via a Job.
var collectedControllerKinds = map[string]bool{
	"ReplicaSet":  true,
	"StatefulSet": true,
	"DaemonSet":   true,
	"Job":         true,
}

func (c *Collector) collectPods(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	pods, err := c.Client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	seenStaticPods := map[string]bool{}
	for _, pod := range pods.Items {
		if isExcludedNamespace(pod.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		// Only inventory standalone pods. Pods managed by a controller we already
		// collect (Deployment/ReplicaSet, StatefulSet, DaemonSet, Job/CronJob) are
		// covered by that controller's template; pods owned by other controllers
		// (e.g. operators/CRDs) are kept so their images are not missed.
		if ownedByCollectedController(pod) {
			continue
		}
		name := pod.Name
		// Static pods (e.g. kube-proxy on GKE) surface as one Node-owned mirror
		// pod per node running the same manifest. Collapse them to a single
		// entry per manifest, named without the node suffix, so the report does
		// not list one near-identical resource per node.
		if base, ok := staticPodBaseName(pod); ok {
			key := pod.Namespace + "/" + base
			if seenStaticPods[key] {
				continue
			}
			seenStaticPods[key] = true
			name = base
		}
		ref := model.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: pod.Namespace, Name: name}
		builder.addResource(ref, pod.Spec, pod.Annotations, pod.Labels, pod.Labels, nil)
	}
	return nil
}

// mirrorPodAnnotation marks the API-server representation of a kubelet static
// pod. The kubelet names mirror pods "<manifest name>-<node name>".
const mirrorPodAnnotation = "kubernetes.io/config.mirror"

func staticPodBaseName(pod corev1.Pod) (string, bool) {
	if _, mirror := pod.Annotations[mirrorPodAnnotation]; !mirror {
		return "", false
	}
	name := pod.Name
	if pod.Spec.NodeName != "" {
		name = strings.TrimSuffix(name, "-"+pod.Spec.NodeName)
	}
	return name, true
}

func ownedByCollectedController(pod corev1.Pod) bool {
	for _, owner := range pod.OwnerReferences {
		if owner.Controller != nil && *owner.Controller && collectedControllerKinds[owner.Kind] {
			return true
		}
	}
	return false
}

func (c *Collector) collectDeployments(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	deployments, err := c.Client.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, deployment := range deployments.Items {
		if isExcludedNamespace(deployment.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		ref := workloadRef("apps/v1", "Deployment", deployment.Namespace, deployment.Name)
		builder.addResource(ref, deployment.Spec.Template.Spec, deployment.Spec.Template.Annotations, deployment.Labels, deployment.Spec.Template.Labels, deployment.Spec.Replicas)
	}
	return nil
}

func (c *Collector) collectStatefulSets(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	statefulSets, err := c.Client.AppsV1().StatefulSets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, statefulSet := range statefulSets.Items {
		if isExcludedNamespace(statefulSet.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		ref := workloadRef("apps/v1", "StatefulSet", statefulSet.Namespace, statefulSet.Name)
		builder.addResource(ref, statefulSet.Spec.Template.Spec, statefulSet.Spec.Template.Annotations, statefulSet.Labels, statefulSet.Spec.Template.Labels, statefulSet.Spec.Replicas)
	}
	return nil
}

func (c *Collector) collectDaemonSets(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	daemonSets, err := c.Client.AppsV1().DaemonSets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, daemonSet := range daemonSets.Items {
		if isExcludedNamespace(daemonSet.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		if daemonSet.Status.DesiredNumberScheduled == 0 && !opts.IncludeZeroDaemonSets {
			continue
		}
		ref := workloadRef("apps/v1", "DaemonSet", daemonSet.Namespace, daemonSet.Name)
		builder.addResource(ref, daemonSet.Spec.Template.Spec, daemonSet.Spec.Template.Annotations, daemonSet.Labels, daemonSet.Spec.Template.Labels, nil)
	}
	return nil
}

func (c *Collector) collectJobs(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	jobs, err := c.Client.BatchV1().Jobs(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, job := range jobs.Items {
		if isExcludedNamespace(job.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		// CronJob-spawned Jobs are covered by their CronJob's job template; only
		// standalone Jobs (Helm hooks, one-shot migrations) are inventoried here.
		if ownedByCronJob(job) {
			continue
		}
		ref := workloadRef("batch/v1", "Job", job.Namespace, job.Name)
		if resource := builder.addResource(ref, job.Spec.Template.Spec, job.Spec.Template.Annotations, job.Labels, job.Spec.Template.Labels, nil); resource != nil && isTerminalJob(job.Status) {
			resource.JobCompleted = true
		}
	}
	return nil
}

func isTerminalJob(status batchv1.JobStatus) bool {
	if status.Active != 0 {
		return false
	}
	if status.Terminating != nil && *status.Terminating != 0 {
		return false
	}
	for _, condition := range status.Conditions {
		if (condition.Type == batchv1.JobComplete || condition.Type == batchv1.JobFailed) && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func ownedByCronJob(job batchv1.Job) bool {
	for _, owner := range job.OwnerReferences {
		if owner.Controller != nil && *owner.Controller && owner.Kind == "CronJob" {
			return true
		}
	}
	return false
}

func (c *Collector) collectCronJobs(ctx context.Context, namespace string, opts Options, builder *inventoryBuilder) error {
	cronJobs, err := c.Client.BatchV1().CronJobs(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, cronJob := range cronJobs.Items {
		if isExcludedNamespace(cronJob.Namespace, opts.ExcludeNamespaces) {
			continue
		}
		ref := workloadRef("batch/v1", "CronJob", cronJob.Namespace, cronJob.Name)
		builder.addResource(ref, cronJob.Spec.JobTemplate.Spec.Template.Spec, cronJob.Spec.JobTemplate.Spec.Template.Annotations, cronJob.Labels, cronJob.Spec.JobTemplate.Spec.Template.Labels, nil)
	}
	return nil
}

func workloadRef(apiVersion, kind, namespace, name string) model.ResourceRef {
	return model.ResourceRef{
		APIVersion: apiVersion,
		Kind:       kind,
		Namespace:  namespace,
		Name:       name,
	}
}

type inventoryBuilder struct {
	inventory *model.Inventory
	images    map[string]*model.ImageInventory
}

// addResource records a workload. workloadLabels are the labels on the workload
// object itself (e.g. Deployment.metadata.labels) and templateLabels are the pod
// template labels. They are merged into ResourceInventory.Labels with the pod
// template winning on conflict, so VDR security-impact-profile labels applied at either level
// (Helm values.labels render to the workload object) are visible to scoring.
func (b *inventoryBuilder) addResource(resource model.ResourceRef, spec corev1.PodSpec, annotations, workloadLabels, templateLabels map[string]string, replicas *int32) *model.ResourceInventory {
	resourceInventory := model.ResourceInventory{
		DirectNodeAccess: spec.HostNetwork,
		Resource:         resource,
		Labels:           mergeLabels(workloadLabels, templateLabels),
		PodLabels:        copyPodLabels(templateLabels),
		Posture:          workloadPosture(spec, replicas),
	}
	for _, c := range spec.Containers {
		b.addContainer(&resourceInventory, resource, spec, annotations, c, "container")
	}
	for _, c := range spec.InitContainers {
		b.addContainer(&resourceInventory, resource, spec, annotations, c, "initContainer")
	}
	if len(resourceInventory.Images) > 0 {
		b.inventory.Resources = append(b.inventory.Resources, resourceInventory)
		return &b.inventory.Resources[len(b.inventory.Resources)-1]
	}
	return nil
}

func (b *inventoryBuilder) addContainer(resourceInventory *model.ResourceInventory, resource model.ResourceRef, spec corev1.PodSpec, annotations map[string]string, c corev1.Container, containerType string) {
	for _, port := range c.Ports {
		if port.HostPort > 0 {
			resourceInventory.DirectNodeAccess = true
		}
	}
	if c.Image == "" {
		return
	}
	restartPolicy := ""
	if c.RestartPolicy != nil {
		restartPolicy = string(*c.RestartPolicy)
	}
	normalized := normalizeImage(c.Image)
	containerImage := model.ContainerImage{
		Name:            c.Name,
		ContainerType:   containerType,
		ImageRef:        c.Image,
		NormalizedImage: normalized,
		RestartPolicy:   restartPolicy,
		Security:        containerSecurity(spec, annotations, c),
	}
	resourceInventory.Images = append(resourceInventory.Images, containerImage)

	ref := resource
	ref.ContainerName = c.Name
	ref.ContainerType = containerType
	ref.RestartPolicy = restartPolicy
	image := b.images[c.Image]
	if image == nil {
		image = &model.ImageInventory{
			ImageRef:        c.Image,
			NormalizedImage: normalized,
		}
		b.images[c.Image] = image
	}
	image.Resources = append(image.Resources, ref)
}

func copyStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	copied := make(map[string]string, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}

// copyPodLabels deliberately returns a non-nil map even when the pod template
// has no labels. Exposure analysis uses nil to distinguish legacy inventories,
// which predate PodLabels, from a currently collected template known to be empty.
func copyPodLabels(values map[string]string) map[string]string {
	copied := make(map[string]string, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}

// mergeLabels combines workload-object labels with pod-template labels. The pod
// template wins on key conflict. Returns nil when both are empty.
func mergeLabels(workload, template map[string]string) map[string]string {
	if len(workload) == 0 && len(template) == 0 {
		return nil
	}
	merged := make(map[string]string, len(workload)+len(template))
	for k, v := range workload {
		merged[k] = v
	}
	for k, v := range template {
		merged[k] = v
	}
	return merged
}

func containerSecurity(spec corev1.PodSpec, annotations map[string]string, c corev1.Container) *model.ContainerSecurity {
	security := model.ContainerSecurity{}
	if c.SecurityContext != nil {
		security.Privileged = copyBool(c.SecurityContext.Privileged)
		security.ReadOnlyRootFilesystem = copyBool(c.SecurityContext.ReadOnlyRootFilesystem)
		if c.SecurityContext.Capabilities != nil {
			security.CapabilitiesAdd = capabilitiesToStrings(c.SecurityContext.Capabilities.Add)
			security.CapabilitiesDrop = capabilitiesToStrings(c.SecurityContext.Capabilities.Drop)
		}
		security.SeccompProfile = seccompProfile(c.SecurityContext.SeccompProfile)
		security.AppArmorProfile = appArmorProfile(c.SecurityContext.AppArmorProfile)
	}
	if security.SeccompProfile == nil && spec.SecurityContext != nil {
		security.SeccompProfile = seccompProfile(spec.SecurityContext.SeccompProfile)
	}
	if security.AppArmorProfile == nil {
		security.AppArmorProfile = appArmorAnnotationProfile(annotations, c.Name)
	}
	if security.AppArmorProfile == nil && spec.SecurityContext != nil {
		security.AppArmorProfile = appArmorProfile(spec.SecurityContext.AppArmorProfile)
	}
	if isZeroContainerSecurity(security) {
		return nil
	}
	return &security
}

func copyBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	copied := *v
	return &copied
}

func capabilitiesToStrings(capabilities []corev1.Capability) []string {
	if len(capabilities) == 0 {
		return nil
	}
	values := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		values = append(values, string(capability))
	}
	return values
}

func seccompProfile(profile *corev1.SeccompProfile) *model.SecurityProfile {
	if profile == nil {
		return nil
	}
	securityProfile := &model.SecurityProfile{Type: string(profile.Type)}
	if profile.LocalhostProfile != nil {
		securityProfile.LocalhostProfile = *profile.LocalhostProfile
	}
	return securityProfile
}

func appArmorProfile(profile *corev1.AppArmorProfile) *model.SecurityProfile {
	if profile == nil {
		return nil
	}
	securityProfile := &model.SecurityProfile{Type: string(profile.Type)}
	if profile.LocalhostProfile != nil {
		securityProfile.LocalhostProfile = *profile.LocalhostProfile
	}
	return securityProfile
}

func appArmorAnnotationProfile(annotations map[string]string, containerName string) *model.SecurityProfile {
	value := annotations["container.apparmor.security.beta.kubernetes.io/"+containerName]
	if value == "" {
		return nil
	}
	switch {
	case value == "runtime/default":
		return &model.SecurityProfile{Type: string(corev1.AppArmorProfileTypeRuntimeDefault)}
	case value == "unconfined":
		return &model.SecurityProfile{Type: string(corev1.AppArmorProfileTypeUnconfined)}
	case strings.HasPrefix(value, "localhost/"):
		return &model.SecurityProfile{
			Type:             string(corev1.AppArmorProfileTypeLocalhost),
			LocalhostProfile: strings.TrimPrefix(value, "localhost/"),
		}
	default:
		return &model.SecurityProfile{Type: value}
	}
}

func isZeroContainerSecurity(security model.ContainerSecurity) bool {
	return security.Privileged == nil &&
		len(security.CapabilitiesAdd) == 0 &&
		len(security.CapabilitiesDrop) == 0 &&
		security.ReadOnlyRootFilesystem == nil &&
		security.SeccompProfile == nil &&
		security.AppArmorProfile == nil
}

func (b *inventoryBuilder) finish() *model.Inventory {
	for _, image := range b.images {
		sort.Slice(image.Resources, func(i, j int) bool {
			return resourceLess(image.Resources[i], image.Resources[j])
		})
		b.inventory.Images = append(b.inventory.Images, *image)
	}
	sort.Slice(b.inventory.Images, func(i, j int) bool {
		return b.inventory.Images[i].ImageRef < b.inventory.Images[j].ImageRef
	})
	sort.Slice(b.inventory.Resources, func(i, j int) bool {
		return resourceLess(b.inventory.Resources[i].Resource, b.inventory.Resources[j].Resource)
	})
	return b.inventory
}

func resourceLess(a, b model.ResourceRef) bool {
	left := []string{a.Provider, a.Project, a.Region, a.Namespace, a.Kind, a.Name, a.ContainerType, a.ContainerName}
	right := []string{b.Provider, b.Project, b.Region, b.Namespace, b.Kind, b.Name, b.ContainerType, b.ContainerName}
	for i := range left {
		if left[i] != right[i] {
			return left[i] < right[i]
		}
	}
	return false
}

func normalizeImage(image string) string {
	ref, err := reference.ParseAnyReference(image)
	if err == nil {
		if named, ok := ref.(reference.Named); ok {
			return reference.FamiliarString(reference.TrimNamed(named))
		}
	}

	if beforeDigest, _, ok := strings.Cut(image, "@"); ok {
		image = beforeDigest
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash {
		return image[:lastColon]
	}
	return image
}
