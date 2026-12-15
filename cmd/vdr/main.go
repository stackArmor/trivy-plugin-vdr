package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/stackArmor/trivy-plugin-vdr/internal/awsconfig"
	"github.com/stackArmor/trivy-plugin-vdr/internal/buildinfo"
	"github.com/stackArmor/trivy-plugin-vdr/internal/cloudpolicy"
	"github.com/stackArmor/trivy-plugin-vdr/internal/cloudrun"
	"github.com/stackArmor/trivy-plugin-vdr/internal/config"
	"github.com/stackArmor/trivy-plugin-vdr/internal/diagnostics"
	"github.com/stackArmor/trivy-plugin-vdr/internal/ecs"
	"github.com/stackArmor/trivy-plugin-vdr/internal/enrich"
	"github.com/stackArmor/trivy-plugin-vdr/internal/enrich/epss"
	"github.com/stackArmor/trivy-plugin-vdr/internal/enrich/vulnrichment"
	"github.com/stackArmor/trivy-plugin-vdr/internal/exposure"
	helmsource "github.com/stackArmor/trivy-plugin-vdr/internal/helm"
	imageinventory "github.com/stackArmor/trivy-plugin-vdr/internal/image"
	"github.com/stackArmor/trivy-plugin-vdr/internal/k8s"
	"github.com/stackArmor/trivy-plugin-vdr/internal/k8scompliance"
	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/manifest"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/registry"
	"github.com/stackArmor/trivy-plugin-vdr/internal/report"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scanner"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scoring"
	"github.com/stackArmor/trivy-plugin-vdr/internal/swarm"
	"github.com/stackArmor/trivy-plugin-vdr/internal/updatecheck"
)

// errCompletedWithFailures signals that the run finished and wrote its report,
// but some images failed to scan. main() maps it to a non-zero exit code
// without printing a fatal-error message (the failures were already logged).
var errCompletedWithFailures = errors.New("completed with scan failures")

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if errors.Is(err, errCompletedWithFailures) {
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "vdr: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "enrich-report" {
		return runEnrichReport(args[1:], os.Stdin, os.Stdout)
	}
	cfg, err := config.ParseWithOutput(args, os.Stdout)
	if err != nil {
		return err
	}
	logger := log.New(log.LevelFromFlags(cfg.Quiet, cfg.Debug))
	if !cfg.SkipUpdateCheck {
		defer logAvailableUpdate(logger, updatecheck.Start(context.Background(), updatecheck.DefaultURL, buildinfo.PluginVersion, logger.Debug))
	}
	switch cfg.Source {
	case config.SourceK8s:
		return runK8s(context.Background(), cfg, logger, os.Stdout)
	case config.SourceK8sCompliance:
		return runK8sCompliance(context.Background(), cfg, logger, os.Stdout)
	case config.SourceCloudRun:
		return runCloudRun(context.Background(), cfg, logger, os.Stdout)
	case config.SourceECS:
		return runECS(context.Background(), cfg, logger, os.Stdout)
	case config.SourceLambda:
		return runLambda(context.Background(), cfg, logger, os.Stdout)
	case config.SourceImage:
		return runImage(context.Background(), cfg, logger, os.Stdout)
	case config.SourceHelm:
		return runHelm(context.Background(), cfg, logger, os.Stdout)
	case config.SourceSwarm:
		return runSwarm(context.Background(), cfg, logger, os.Stdout)
	default:
		return fmt.Errorf("source %q is not implemented yet", cfg.Source)
	}
}

func runK8sCompliance(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	collector, contextName, err := k8s.NewForCurrentContext(cfg.ContextName)
	if err != nil {
		return err
	}
	namespaces := cfg.Namespaces
	if cfg.AllNamespaces {
		namespaces = nil
	}

	logger.Info("scanning Kubernetes compliance in context %q with Trivy's built-in rules", contextName)
	resources, clusterName, err := (k8scompliance.TrivyRunner{
		CacheDir: cfg.CacheDir,
	}).Scan(ctx, k8scompliance.ScanOptions{
		// Real kubectx only, empty in-cluster -- not the resolved identity.
		KubeContext:       collector.KubeContext,
		Namespaces:        namespaces,
		ExcludeNamespaces: cfg.ExcludeNamespaces,
		Timeout:           cfg.Timeout,
		MinSeverity:       cfg.MinSeverity,
	})
	if err != nil {
		return err
	}

	logger.Info("mapping compliance results to Kubernetes resources and parent controllers")
	controllerIndex, warnings := k8scompliance.BuildControllerIndex(ctx, collector.Client, namespaces, cfg.ExcludeNamespaces)
	controllerIndex.Enrich(resources)
	for _, warning := range warnings {
		logger.Warn("%s", warning)
	}

	scannerVersion, scannerMetadata, versionErr := (scanner.TrivyRunner{Binary: cfg.TrivyBinary, CacheDir: cfg.CacheDir}).VersionMetadata(ctx)
	var scannerMetadataPtr *model.ScannerMetadata
	if versionErr != nil {
		scannerVersion = "unknown"
		logger.Warn("could not determine Trivy version: %v", versionErr)
	} else {
		scannerMetadataPtr = &scannerMetadata
	}
	if clusterName == "" {
		clusterName = contextName
	}
	complianceReport := k8scompliance.BuildReport(resources, k8scompliance.ReportOptions{
		ScannerVersion:  scannerVersion,
		ScannerMetadata: scannerMetadataPtr,
		PluginVersion:   buildinfo.PluginVersion,
		ClusterName:     clusterName,
		Warnings:        warnings,
	})
	logger.Info("compliance scan: %d resources, %d failed checks", complianceReport.Summary.Resources, complianceReport.Summary.FailedChecks)
	return writeK8sComplianceReport(stdout, cfg.Output, cfg.Format, complianceReport)
}

func runHelm(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	namespace := cfg.Namespaces[0]
	applicationChart := helmsource.Chart{
		Reference:   cfg.Chart,
		Version:     cfg.ChartVersion,
		Repository:  cfg.ChartRepo,
		ReleaseName: cfg.ReleaseName,
		Namespace:   namespace,
		ValuesFiles: cfg.ValuesFiles,
		KubeVersion: cfg.KubeVersion,
		APIVersions: cfg.APIVersions,
		IncludeCRDs: cfg.IncludeCRDs,
	}
	logger.Info("rendering Helm chart %q as release %q in namespace %q", cfg.Chart, cfg.ReleaseName, namespace)
	applicationYAML, err := helmsource.Render(ctx, applicationChart)
	if err != nil {
		return err
	}
	documents := []manifest.Document{{Name: cfg.Chart, YAML: applicationYAML, DefaultNamespace: namespace}}

	if cfg.IngressChart != "" {
		ingressChart := helmsource.Chart{
			Reference:   cfg.IngressChart,
			Version:     cfg.IngressChartVersion,
			Repository:  cfg.IngressChartRepo,
			ReleaseName: cfg.IngressReleaseName,
			Namespace:   cfg.IngressNamespace,
			ValuesFiles: cfg.IngressValuesFiles,
			KubeVersion: cfg.KubeVersion,
			APIVersions: cfg.APIVersions,
			IncludeCRDs: cfg.IncludeCRDs,
		}
		logger.Info("rendering ingress/Gateway Helm chart %q as release %q in namespace %q", cfg.IngressChart, cfg.IngressReleaseName, cfg.IngressNamespace)
		ingressYAML, renderErr := helmsource.Render(ctx, ingressChart)
		if renderErr != nil {
			return renderErr
		}
		documents = append(documents, manifest.Document{Name: cfg.IngressChart, YAML: ingressYAML, DefaultNamespace: cfg.IngressNamespace})
	}

	var clusterDefaults map[string]string
	if cfg.ConfigMap != "" {
		clusterDefaults, err = manifest.LoadConfigMap(cfg.ConfigMap)
		if err != nil {
			return err
		}
		logger.Info("loaded Helm scan ConfigMap from %s", cfg.ConfigMap)
	}

	collection, err := manifest.Collect(ctx, documents, manifest.Options{
		ContextName:        "helm:" + cfg.Chart,
		ClusterDefaults:    clusterDefaults,
		CollectPullSecrets: !cfg.SkipRegistryAuth,
	}, logger)
	if err != nil {
		return err
	}
	inventory := collection.Inventory
	logger.Info("inventory: %d rendered workloads, %d unique images", len(inventory.Resources), len(inventory.Images))
	warnings := append([]string(nil), collection.Warnings...)
	for _, warning := range warnings {
		logger.Warn("%s", warning)
	}

	exposures := map[model.ResourceRef]model.Exposure{}
	if !cfg.SkipExposure {
		logger.Info("analyzing declared Ingress and Gateway exposure from rendered manifests")
		exposures = exposure.AnalyzeWithOptions(inventory, collection.ExposureObjects, exposure.AnalyzeOptions{Declared: true})
		warning := "Helm exposure is evaluated from rendered deployment intent; load-balancer provisioning and runtime status were not observed"
		warnings = append(warnings, warning)
		logger.Warn("%s", warning)
	}
	if cfg.ReachabilityOnly {
		logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		return reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	}

	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		res, buildErr := registry.Build(ctx, inventoryImageRefs(inventory), collection.PullSecretAuths, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if buildErr != nil {
			return buildErr
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, warning := range res.Warnings {
			warnings = append(warnings, "registry auth: "+warning)
			logger.Warn("registry auth: %s", warning)
		}
		logger.Info("registry auth: configured credentials for %d registries (%d from rendered secrets)", res.Registries, len(collection.PullSecretAuths))
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, exposures)
}

func runK8s(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) (runErr error) {
	var bundle *diagnostics.Bundle
	if cfg.DebugBundle != "" {
		var err error
		bundle, err = diagnostics.New(cfg.DebugBundle)
		if err != nil {
			return fmt.Errorf("create debug bundle: %w", err)
		}
		bundle.SetScope(cfg.Namespaces, cfg.ExcludeNamespaces)
		ctx = diagnostics.WithBundle(ctx, bundle)
		bundle.AddJSON("scan/settings.json", map[string]any{
			"pluginVersion": buildinfo.PluginVersion, "source": cfg.Source, "contextName": cfg.ContextName,
			"namespaces": cfg.Namespaces, "allNamespaces": cfg.AllNamespaces, "excludeNamespaces": cfg.ExcludeNamespaces,
			"includeZeroDaemonSets": cfg.IncludeZeroDaemonSets, "skipExposure": cfg.SkipExposure,
			"reachabilityOnly": cfg.ReachabilityOnly, "scanReachabilityOnly": cfg.ScanReachabilityOnly,
			"skipRegistryAuth": cfg.SkipRegistryAuth, "imageSrc": cfg.ImageSrc, "timeout": cfg.Timeout.String(),
		})
		defer func() {
			outcome := "success"
			if runErr != nil {
				bundle.AddJSON("scan/error.json", map[string]any{"message": runErr.Error()})
				outcome = "scan error; report may be incomplete"
			}
			if errors.Is(runErr, errCompletedWithFailures) {
				outcome = "completed with image scan failures"
			}
			if err := bundle.Finish(outcome); err != nil {
				logger.Error("could not finish Kubernetes debug bundle: %v", err)
				runErr = errors.Join(runErr, fmt.Errorf("finish debug bundle: %w", err))
			} else {
				logger.Info("Kubernetes debug bundle written to %s", cfg.DebugBundle)
			}
		}()
	}
	collector, contextName, err := k8s.NewForCurrentContextWithBundle(cfg.ContextName, bundle)
	if err != nil {
		return err
	}

	k8sOptions := k8s.Options{
		Namespaces:            cfg.Namespaces,
		AllNamespaces:         cfg.AllNamespaces,
		ExcludeNamespaces:     cfg.ExcludeNamespaces,
		IncludeZeroDaemonSets: cfg.IncludeZeroDaemonSets,
	}
	if cfg.SIPConfigMap != "" {
		clusterDefaults, loadErr := manifest.LoadConfigMap(cfg.SIPConfigMap)
		if loadErr != nil {
			return loadErr
		}
		k8sOptions.ClusterDefaultsOverride = clusterDefaults
		logger.Info("loaded Kubernetes SIP ConfigMap from %s; overriding the in-cluster ConfigMap", cfg.SIPConfigMap)
	}
	if bundle != nil {
		bundle.AddJSON("scan/context.json", map[string]any{"contextName": contextName})
		logger.Info("collecting supporting Kubernetes diagnostics")
		collector.CollectDiagnostics(ctx, k8sOptions, bundle)
	}
	logger.Info("collecting Kubernetes inventory from context %q", contextName)
	inventory, err := collector.Collect(ctx, k8sOptions)
	if err != nil {
		return err
	}
	if bundle != nil {
		bundle.AddJSON("scan/inventory.json", inventory)
	}
	logger.Info("inventory: %d workloads, %d unique images", len(inventory.Resources), len(inventory.Images))
	if cloud := inventory.Cloud; cloud != nil {
		logger.Info("cloud scope: provider=%s %s=%s regions=%v", cloud.Provider, cloud.AccountType, cloud.AccountID, cloud.Regions)
	}
	runtimeIssues, runtimeErr := collector.CollectPodRuntimeIssues(ctx, k8sOptions)
	if bundle != nil && runtimeErr == nil {
		bundle.AddJSON("scan/runtime-issues.json", runtimeIssues)
	}
	if runtimeErr != nil {
		// Runtime status is operational context only. It must not prevent an
		// inventory and image-vulnerability report when the status read fails.
		logger.Warn("could not inspect Kubernetes pod runtime status: %v", runtimeErr)
	} else if len(runtimeIssues) > 0 {
		logger.Warn("%d Kubernetes workload runtime issue(s) need cluster-administrator attention:", len(runtimeIssues))
		for _, issue := range runtimeIssues {
			message := issue.Message
			if message == "" {
				message = "no status message was provided"
			}
			if issue.Container != "" {
				logger.Warn("  - workload %s; pod %s/%s; container %s: %s (%s). Cluster administrator should investigate the image reference, registry access, and imagePullSecrets.", issue.Workload, issue.Namespace, issue.Pod, issue.Container, issue.Reason, message)
				continue
			}
			since := ""
			if issue.Since != "" {
				since = fmt.Sprintf(" since %s", issue.Since)
			}
			logger.Warn("  - workload %s; pod %s/%s: Pending%s (%s: %s). Cluster administrator should investigate.", issue.Workload, issue.Namespace, issue.Pod, since, issue.Reason, message)
		}
	}

	var warnings []string
	for _, w := range inventory.Warnings {
		logger.Warn("%s", w)
	}
	warnings = append(warnings, inventory.Warnings...)

	exposures := map[model.ResourceRef]model.Exposure{}
	if !cfg.SkipExposure {
		logger.Info("analyzing service exposure")
		objects, exposureWarnings, err := collector.CollectExposureObjectsWithWarnings(ctx, k8sOptions)
		if err != nil {
			return err
		}
		warnings = append(warnings, exposureWarnings...)
		for _, w := range exposureWarnings {
			logger.Warn("%s", w)
		}
		if len(exposureWarnings) > 0 {
			logger.Warn("ingress/gateway exposure discovery incomplete (%d error(s) above); workloads will not be reported as not internet-accessible", len(exposureWarnings))
		}
		for _, w := range objects.IgnoredRouteWarnings {
			logger.Debug("%s (no Gateway listener accepts this route kind)", w)
		}
		for _, w := range objects.IgnoredOptionalWarnings {
			logger.Debug("%s (no collected Ingress, IngressClass, or Gateway consumes this optional CRD)", w)
		}
		if objects.NodesPrivateReason != "" {
			logger.Info("node reachability check: %s", objects.NodesPrivateReason)
		}
		var exposureConflicts []string
		objects.InternetAccessibleIngressClasses, objects.InternetAccessibleGatewayClasses,
			objects.NotInternetAccessibleIngressClasses, objects.NotInternetAccessibleGatewayClasses,
			objects.NotInternetAccessibleServices, exposureConflicts =
			exposure.ClassOverridesFromConfigMap(inventory.ClusterDefaults)
		for _, conflict := range exposureConflicts {
			logger.Error("%s", conflict)
		}
		exposures = exposure.Analyze(inventory, objects)
	}
	if cfg.ReachabilityOnly {
		logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		return reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	}

	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		secretAuths, secretWarnings, err := collector.CollectPullSecretAuths(ctx, k8sOptions, logger)
		if err != nil {
			return err
		}
		warnings = append(warnings, secretWarnings...)

		res, err := registry.Build(ctx, inventoryImageRefs(inventory), secretAuths, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if err != nil {
			return err
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, w := range res.Warnings {
			warnings = append(warnings, "registry auth: "+w)
		}
		logger.Info("registry auth: configured credentials for %d registries (%d from cluster secrets)", res.Registries, len(secretAuths))
		for _, w := range secretWarnings {
			logger.Warn("%s", w)
		}
		for _, w := range res.Warnings {
			logger.Warn("registry auth: %s", w)
		}
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, exposures)
}

func runCloudRun(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	client, err := cloudrun.NewGCPClient(ctx, cloudrun.ClientOptions{ImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount})
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			logger.Warn("closing Google Cloud clients: %v", closeErr)
		}
	}()

	options := cloudrun.Options{Project: cfg.Project, Regions: cfg.Regions, IncludeFunctions: cfg.IncludeFunctions}
	collector := cloudrun.Collector{Client: client}
	logger.Info("collecting Cloud Run inventory from project %q regions %v", cfg.Project, cfg.Regions)
	inventory, services, jobs, err := collector.CollectResources(ctx, options)
	if err != nil {
		return err
	}
	logger.Info("inventory: %d Cloud Run resources, %d unique images", len(inventory.Resources), len(inventory.Images))

	var warnings []string
	for _, w := range inventory.Warnings {
		logger.Warn("%s", w)
	}
	warnings = append(warnings, inventory.Warnings...)

	exposures := map[model.ResourceRef]model.Exposure{}
	if !cfg.SkipExposure {
		logger.Info("analyzing Cloud Run exposure")
		cloudRunExposures, exposureWarnings, err := cloudrun.AnalyzeExposure(ctx, inventory, services, jobs, client)
		if err != nil {
			return err
		}
		exposures = cloudRunExposures
		for _, w := range exposureWarnings {
			warnings = append(warnings, w)
			logger.Warn("%s", w)
		}
	}
	if cfg.ReachabilityOnly {
		logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		return reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	}

	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		res, err := registry.Build(ctx, inventoryImageRefs(inventory), nil, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if err != nil {
			return err
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, w := range res.Warnings {
			warnings = append(warnings, "registry auth: "+w)
			logger.Warn("registry auth: %s", w)
		}
		logger.Info("registry auth: configured credentials for %d registries", res.Registries)
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, exposures)
}

func runECS(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	client, err := ecs.NewAWSClient(ctx, ecs.ClientOptions{Profile: cfg.AWSProfile, RoleARN: cfg.AWSRoleARN})
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			logger.Warn("closing AWS clients: %v", closeErr)
		}
	}()

	options := ecs.Options{
		Regions:             cfg.Regions,
		TaskDefinitionScope: ecs.TaskDefinitionScope(cfg.ECSTaskDefinitionScope),
	}
	collector := ecs.Collector{Client: client}
	logger.Info("collecting ECS inventory from regions %v (task-definition-scope=%s)", cfg.Regions, cfg.ECSTaskDefinitionScope)
	inventory, taskDefinitions, err := collector.CollectResources(ctx, options)
	if err != nil {
		return err
	}
	var warnings []string
	for _, w := range inventory.Warnings {
		logger.Warn("%s", w)
	}
	warnings = append(warnings, inventory.Warnings...)

	runtimeSignals, runtimeWarnings := client.CollectRuntimeSignals(ctx, cfg.Regions)
	for _, w := range runtimeWarnings {
		warnings = append(warnings, w)
		logger.Warn("%s", w)
	}
	runtimeMetadata := ecs.AnalyzeRuntime(taskDefinitions, runtimeSignals)
	ecs.AttachRuntimeMetadata(inventory, runtimeMetadata)
	logger.Info("inventory: %d ECS resources, %d unique images", len(inventory.Resources), len(inventory.Images))

	exposures := map[model.ResourceRef]model.Exposure{}
	if !cfg.SkipExposure {
		exposureGraph, exposureWarnings := client.CollectExposureGraph(ctx, cfg.Regions, taskDefinitions)
		for _, w := range exposureWarnings {
			warnings = append(warnings, w)
			logger.Warn("%s", w)
		}
		exposures = ecs.AnalyzeExposureFromGraph(inventory, runtimeMetadata, exposureGraph)
	}
	if cfg.ReachabilityOnly {
		logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		return reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	}

	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		secretAuths, secretWarnings := ecs.RepositoryCredentialAuths(ctx, taskDefinitions, client)
		for _, w := range secretWarnings {
			warnings = append(warnings, "registry auth: "+w)
			logger.Warn("registry auth: %s", w)
		}
		res, err := registry.Build(ctx, inventoryImageRefs(inventory), secretAuths, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if err != nil {
			return err
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, w := range res.Warnings {
			warnings = append(warnings, "registry auth: "+w)
			logger.Warn("registry auth: %s", w)
		}
		logger.Info("registry auth: configured credentials for %d registries", res.Registries)
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, exposures)
}

// collectSwarmViaSSM reads the swarm inventory and vdr-fedramp config from a
// manager node over SSM Run Command. A variable so tests can replace it.
var collectSwarmViaSSM = func(ctx context.Context, cfg config.Config) (swarm.Collected, error) {
	key, value, err := swarm.ParseManagerTag(cfg.SwarmSSMManagerTag)
	if err != nil {
		return swarm.Collected{}, err
	}
	awsCfg, err := awsconfig.Load(ctx, cfg.Regions[0], cfg.AWSProfile, cfg.AWSRoleARN)
	if err != nil {
		return swarm.Collected{}, err
	}
	return swarm.CollectViaSSM(ctx, ssm.NewFromConfig(awsCfg), ec2.NewFromConfig(awsCfg), swarm.SSMOptions{
		ManagerTagKey:   key,
		ManagerTagValue: value,
		ConfigName:      cfg.SwarmConfigName,
	})
}

func runSwarm(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	var servicesRaw, configRaw []byte
	servicesSource, configSource := cfg.SwarmServicesFile, cfg.SwarmConfigFile
	if cfg.SwarmSSMManagerTag != "" {
		logger.Info("collecting Swarm inventory over SSM from the running instance tagged %s in %s", cfg.SwarmSSMManagerTag, cfg.Regions[0])
		collected, err := collectSwarmViaSSM(ctx, cfg)
		if err != nil {
			return err
		}
		servicesRaw = collected.Services
		servicesSource = "SSM " + collected.InstanceID
		if configSource == "" {
			configRaw, configSource = collected.FedRAMPConfig, "SSM "+collected.InstanceID
		}
	} else {
		var err error
		if servicesRaw, err = os.ReadFile(cfg.SwarmServicesFile); err != nil {
			return fmt.Errorf("read swarm services file: %w", err)
		}
	}
	if cfg.SwarmConfigFile != "" {
		var err error
		if configRaw, err = os.ReadFile(cfg.SwarmConfigFile); err != nil {
			return fmt.Errorf("read swarm config: %w", err)
		}
	}

	services, err := swarm.ParseServices(bytes.NewReader(servicesRaw))
	if err != nil {
		return fmt.Errorf("%s: %w", servicesSource, err)
	}
	inventory := swarm.BuildInventory(cfg.ContextName, services)
	logger.Info("inventory: %d Swarm services, %d unique images", len(inventory.Resources), len(inventory.Images))
	exposureConfig := swarm.ExposureConfig{ProxyLabelPrefixes: []string{swarm.DefaultProxyLabelPrefix}}
	if configRaw != nil {
		data, loadedExposure, err := swarm.ParseFedRAMPConfig(configRaw)
		if err != nil {
			return fmt.Errorf("%s: %w", configSource, err)
		}
		if len(data) == 0 {
			configName := cfg.SwarmConfigName
			if configName == "" {
				configName = swarm.FedRAMPConfigName
			}
			logger.Warn("swarm config from %s is empty or the %s config does not exist; using built-in defaults (Class B, single-agency)", configSource, configName)
		}
		// A supplied config fails the run instead of silently falling back
		// to defaults, as --sip-config-map does.
		// Validate against the same rubric the report applies it to, so a
		// config that passes here cannot fail (and silently fall back) there.
		base, err := baseScoringConfig(cfg)
		if err != nil {
			return err
		}
		if err := base.ApplyClusterDefaults(data); err != nil {
			return fmt.Errorf("%s: %w", configSource, err)
		}
		inventory.ClusterDefaults = data
		exposureConfig = loadedExposure
	}

	var warnings []string
	exposures := map[model.ResourceRef]model.Exposure{}
	if !cfg.SkipExposure {
		var exposureWarnings []string
		exposures, exposureWarnings = swarm.AnalyzeExposure(cfg.ContextName, services, exposureConfig)
		for _, w := range exposureWarnings {
			warnings = append(warnings, w)
			logger.Warn("%s", w)
		}
	}
	if cfg.ReachabilityOnly {
		logger.Info("reachability-only mode: skipping registry authentication and Trivy image scans")
		return reportInventory(ctx, cfg, logger, stdout, inventory, nil, warnings, exposures, nil, nil)
	}

	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		res, err := registry.Build(ctx, inventoryImageRefs(inventory), nil, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if err != nil {
			return err
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, w := range res.Warnings {
			warnings = append(warnings, "registry auth: "+w)
			logger.Warn("registry auth: %s", w)
		}
		logger.Info("registry auth: configured credentials for %d registries", res.Registries)
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, exposures)
}

func runImage(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer) error {
	inventory := imageinventory.Collect(cfg.ImageRefs)
	logger.Info("inventory: %d standalone images", len(inventory.Images))

	var warnings []string
	var dockerConfigDir string
	var registryAuths map[string]registry.DockerAuth
	if !cfg.SkipRegistryAuth {
		res, err := registry.Build(ctx, inventoryImageRefs(inventory), nil, registry.Options{
			EnableGcloud:                 !cfg.NoGcloudAuth,
			EnableECR:                    !cfg.NoECRAuth,
			GCPImpersonateServiceAccount: cfg.GCPImpersonateServiceAccount,
			AWSRoleARN:                   cfg.AWSRoleARN,
			AWSProfile:                   cfg.AWSProfile,
		}, logger)
		if err != nil {
			return err
		}
		defer res.Cleanup()
		dockerConfigDir = res.Dir
		registryAuths = res.Credentials
		for _, w := range res.Warnings {
			warnings = append(warnings, "registry auth: "+w)
			logger.Warn("registry auth: %s", w)
		}
		logger.Info("registry auth: configured credentials for %d registries", res.Registries)
	}

	return scanAndReport(ctx, cfg, logger, stdout, inventory, warnings, dockerConfigDir, registryAuths, nil)
}

func scanAndReport(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer, inventory *model.Inventory, warnings []string, dockerConfigDir string, registryAuths map[string]registry.DockerAuth, exposures map[model.ResourceRef]model.Exposure) error {
	trivyRunner := scanner.TrivyRunner{
		Binary:           cfg.TrivyBinary,
		ImageSrc:         cfg.ImageSrc,
		CacheDir:         cfg.CacheDir,
		DockerConfigDir:  dockerConfigDir,
		RegistryAuths:    registryAuths,
		OCIVEXIncluded:   cfg.OCIVEXIncluded,
		VEXOCIRegistries: cfg.VEXOCIRegistries,
		Logger:           logger,
	}
	if cfg.GoBinaryFilter {
		trivyRunner.GoBinaryFilter = scanner.NewGoBinaryFilter(cfg.CacheMinFreeGB, cfg.CacheMinFreePercent)
		defer trivyRunner.GoBinaryFilter.LogSummary(logger)
	}
	logger.Info("downloading Trivy vulnerability and Java databases")
	if dbErr := trivyRunner.EnsureDatabases(ctx); dbErr != nil {
		logger.Error("database download failed: %v", dbErr)
		warnings = append(warnings, fmt.Sprintf("database download failed: %v", dbErr))
	} else {
		logger.Info("databases ready")
		trivyRunner.SkipDBUpdate = true
	}
	if cfg.RuntimeWASM {
		if !trivyRunner.SupportsModuleDir(ctx) {
			logger.Warn("installed Trivy binary does not advertise --module-dir; skipping bundled runtime WASM detector")
		} else {
			moduleDir, cleanupModules, modErr := scanner.PrepareRuntimeModuleDir("")
			if modErr != nil {
				logger.Warn("could not prepare bundled runtime WASM module (%v); continuing without unpackaged runtime detection", modErr)
				warnings = append(warnings, fmt.Sprintf("runtime WASM module setup failed: %v", modErr))
			} else {
				defer cleanupModules()
				trivyRunner.ModuleDir = moduleDir
				idx, idxErr := scanner.LoadRuntimeAdvisoryIndex(ctx, cfg.CacheDir, scanner.RuntimeAdvisoryOptions{
					ForceRefresh: cfg.RefreshEnrichment,
					Logger:       logger,
				})
				if idxErr != nil {
					logger.Warn("could not load runtime advisories (%v); continuing without unpackaged runtime matching", idxErr)
					warnings = append(warnings, fmt.Sprintf("runtime advisory load failed: %v", idxErr))
				} else {
					trivyRunner.RuntimeMatcher = scanner.NewRuntimeMatcher(idx)
					defer trivyRunner.RuntimeMatcher.LogSummary(logger)
					logger.Info("runtime WASM detector enabled (%d OpenJDK advisories from Trivy DB, %d Node.js advisories from %s)",
						idx.JDKAdvisoryCount(), idx.NodeAdvisoryCount(), idx.NodeSource())
				}
			}
		}
	}
	trivyRunner = trivyRunner.WithSelfHeal().WithRuntimeFailSafe()
	// For parallel scans, give each worker an isolated cache directory (databases
	// hardlinked from the shared cache, private scan cache) so concurrent scans
	// don't deadlock on Trivy's shared cache lock.
	if cfg.ParallelScans > 1 {
		runnerWithCaches, cleanup, cacheErr := trivyRunner.PrepareWorkerCaches(cfg.ParallelScans)
		if cacheErr != nil {
			logger.Warn("could not prepare isolated scan caches (%v); scanning may be unreliable in parallel", cacheErr)
		} else {
			trivyRunner = runnerWithCaches
			defer cleanup()
			logger.Info("prepared %d isolated scan caches", cfg.ParallelScans)
		}
	}

	logger.Info("scanning %d images with Trivy (%d parallel)", len(inventory.Images), cfg.ParallelScans)
	scanStart := time.Now()
	findings, scanWarnings, err := scanner.ScanInventoryWithOptions(ctx, inventory, trivyRunner, scanner.ScanOptions{
		Timeout:             cfg.Timeout,
		ParallelScans:       cfg.ParallelScans,
		CacheCleanup:        scanner.CleanupPolicy(cfg.CacheCleanup),
		CacheDir:            cfg.CacheDir,
		CacheMinFreeGB:      cfg.CacheMinFreeGB,
		CacheMinFreePercent: cfg.CacheMinFreePercent,
		Logger:              logger,
	})
	if err != nil {
		return err
	}
	// Per-image failures are already logged inline as they occur (with full
	// detail) by the scanner; here we only emit a concise aggregated summary.
	failedImages := failedImageScans(scanWarnings)
	skippedImages := skippedImageScans(scanWarnings)
	scanFailures := len(failedImages)
	if scanFailures > 0 {
		logger.Warn("%d of %d images failed to scan:", scanFailures, len(inventory.Images))
		for _, w := range scanWarnings {
			if w.ImageRef != "" && !w.Skipped {
				if w.Platform != "" {
					logger.Warn("  - %s (%s)", w.ImageRef, w.Platform)
				} else {
					logger.Warn("  - %s", w.ImageRef)
				}
			}
		}
	}
	logger.Info("scan complete in %s: %d findings, %d images failed, %d images skipped", time.Since(scanStart).Round(time.Millisecond), len(findings), scanFailures, len(skippedImages))

	if !cfg.SkipEnrichment && !cfg.ScanReachabilityOnly {
		logger.Info("enriching findings with EPSS and vulnrichment data")
		epssStore := epss.NewStore(cfg.CacheDir, epss.WithForceRefresh(cfg.RefreshEnrichment), epss.WithLogger(logger))
		vulnrichmentStore := vulnrichment.NewStore(cfg.CacheDir, vulnrichment.WithForceRefresh(cfg.RefreshEnrichment), vulnrichment.WithLogger(logger))
		var enrichWarnings []enrich.Warning
		findings, enrichWarnings, err = enrich.EnrichFindings(ctx, findings, epssStore, vulnrichmentStore)
		if err != nil {
			logger.Warn("enrichment incomplete due to context error: %v", err)
			warnings = append(warnings, fmt.Sprintf("Enrichment: incomplete (%v)", err))
		}
		warnings = append(warnings, enrichmentWarnings(enrichWarnings)...)
		fetched, cached, failed := vulnrichmentStore.Stats()
		if failed > 0 {
			logger.Info("vulnrichment: %d records fetched, %d from cache, %d failed", fetched, cached, failed)
		} else {
			logger.Info("vulnrichment: %d records fetched, %d from cache", fetched, cached)
		}
	} else if cfg.ScanReachabilityOnly {
		logger.Info("scan-reachability-only mode: skipping EPSS and vulnrichment enrichment")
	}

	warnings = append(warnings, scannerWarnings(scanWarnings)...)

	if err := reportInventory(ctx, cfg, logger, stdout, inventory, findings, warnings, exposures, failedImages, skippedImages); err != nil {
		return err
	}

	if scanFailures > 0 {
		logger.Error("completed with %d image scan failure(s); see warnings in the report", scanFailures)
		return errCompletedWithFailures
	}
	logger.Info("completed successfully")
	return nil
}

func reportInventory(ctx context.Context, cfg config.Config, logger *log.Logger, stdout io.Writer, inventory *model.Inventory, findings []model.Finding, warnings []string, exposures map[model.ResourceRef]model.Exposure, failedImages, skippedImages []model.FailedImageScan) error {
	if cfg.Dedupe {
		logger.Info("duplicate findings are merged by default since v2.0.0; pass --no-dedupe for the previous behavior")
	}
	scoringConfig, err := baseScoringConfig(cfg)
	if err != nil {
		return err
	}
	if cfg.ScoringConfig != "" {
		logger.Info("loaded PAIN scoring config from %s", cfg.ScoringConfig)
	}
	// Effective cluster-wide FedRAMP defaults (from the in-cluster ConfigMap or
	// --sip-config-map) override the config-file defaults.
	if inventory != nil && len(inventory.ClusterDefaults) > 0 {
		if applyErr := scoringConfig.ApplyClusterDefaults(inventory.ClusterDefaults); applyErr != nil {
			logIncompatibleClusterConfig(logger, applyErr)
		} else {
			logger.Info("applied cluster FedRAMP defaults (class=%s, default security-impact profile=%s)", scoringConfig.Defaults.Class, scoringConfig.DefaultSecurityImpactProfile())
		}
	}
	if err := applySecurityRequirementsCeiling(cfg.SecurityRequirementsCeiling, scoringConfig, logger); err != nil {
		return err
	}

	if cfg.CloudConfig != "" {
		if exposures == nil {
			exposures = map[model.ResourceRef]model.Exposure{}
		}
		if err := cloudpolicy.Apply(cfg.CloudConfig, inventory, scoringConfig, exposures); err != nil {
			return fmt.Errorf("apply cloud config: %w", err)
		}
	}
	// The CycloneDX VEX output is asset-centric: it emits one vulnerability per
	// (CVE, affected asset) and attaches each asset's WorkloadPosture. The
	// resources view is what carries per-asset findings and posture, so build the
	// primary report with that view when CycloneDX is requested. The json and
	// table paths are unaffected and continue to honor cfg.View.
	primaryView := cfg.View
	if cfg.Format == config.FormatCycloneDX {
		primaryView = report.ViewResources
	}
	if bundle := diagnostics.FromContext(ctx); bundle != nil {
		bundle.AddJSON("scan/scoring-config.json", scoringConfig)
	}
	scannerVersion, scannerMetadata, versionErr := (scanner.TrivyRunner{Binary: cfg.TrivyBinary, CacheDir: cfg.CacheDir}).VersionMetadata(ctx)
	var scannerMetadataPtr *model.ScannerMetadata
	if versionErr != nil {
		scannerVersion = "unknown"
		logger.Warn("could not determine Trivy version: %v", versionErr)
	} else {
		scannerMetadataPtr = &scannerMetadata
	}
	primary := report.Build(inventory, findings, exposures, report.Options{
		ScannerVersion:       scannerVersion,
		ScannerMetadata:      scannerMetadataPtr,
		PluginVersion:        buildinfo.PluginVersion,
		View:                 primaryView,
		MinSeverity:          cfg.MinSeverity,
		MinEPSS:              cfg.MinEPSS,
		Warnings:             warnings,
		Scoring:              scoringConfig,
		ClassificationOnly:   cfg.ScanReachabilityOnly,
		SuppressEnrichments:  cfg.ScanReachabilityOnly,
		IncludeChainTaxonomy: cfg.IncludeChainTaxonomy,
		Dedupe:               cfg.Dedupe,
		FailedImageScans:     failedImages,
		SkippedImageScans:    skippedImages,
		ReachabilityOnly:     cfg.ReachabilityOnly,
	})
	if bundle := diagnostics.FromContext(ctx); bundle != nil {
		bundle.AddJSON("scan/report.json", primary)
	}
	if err := writePrimaryReport(stdout, cfg.Output, cfg.Format, primary); err != nil {
		return err
	}
	if cfg.HTMLOutput != "" {
		htmlReport := report.Build(inventory, findings, exposures, report.Options{
			ScannerVersion:       scannerVersion,
			ScannerMetadata:      scannerMetadataPtr,
			PluginVersion:        buildinfo.PluginVersion,
			View:                 report.ViewResources,
			MinSeverity:          cfg.MinSeverity,
			MinEPSS:              cfg.MinEPSS,
			Warnings:             warnings,
			Scoring:              scoringConfig,
			ClassificationOnly:   cfg.ScanReachabilityOnly,
			SuppressEnrichments:  cfg.ScanReachabilityOnly,
			IncludeChainTaxonomy: cfg.IncludeChainTaxonomy,
			Dedupe:               cfg.Dedupe,
			FailedImageScans:     failedImages,
			SkippedImageScans:    skippedImages,
			ReachabilityOnly:     cfg.ReachabilityOnly,
		})
		if err := writeHTMLReport(cfg.HTMLOutput, cfg.HTMLTemplate, htmlReport); err != nil {
			return err
		}
		logger.Info("wrote HTML report to %s", cfg.HTMLOutput)
	}
	return nil
}

const vdrConfigMapAIHelpURL = "https://github.com/stackArmor/vdr-agent-skills"

// baseScoringConfig is the rubric cluster defaults are applied over: the
// --scoring-config file, else the built-in default.
func baseScoringConfig(cfg config.Config) (*scoring.Config, error) {
	if cfg.ScoringConfig == "" {
		return scoring.Default(), nil
	}
	loaded, err := scoring.Load(cfg.ScoringConfig)
	if err != nil {
		return nil, fmt.Errorf("load scoring config: %w", err)
	}
	return loaded, nil
}

// logAvailableUpdate reports a newer plugin release once the run finishes, so
// the notice is the last line an operator sees rather than lost mid-scan.
func logAvailableUpdate(logger *log.Logger, wait func() (updatecheck.Result, bool)) {
	result, ok := wait()
	if !ok || !result.UpdateAvailable() {
		return
	}
	logger.Warn("trivy-plugin-vdr %s is available (running %s); upgrade with 'trivy plugin upgrade vdr'. Release notes: %s", result.Latest, result.Current, result.URL)
}

// applySecurityRequirementsCeiling resolves --security-requirements-ceiling
// against the loaded scoring config. A vector overrides every other source;
// configmap applies the vdr-fedramp ConfigMap's securityRequirementsCeiling.
// Without the flag the ConfigMap ceiling is ignored: ThreatAlert scores with the
// ceiling it holds for the system, so a local scan does not cap by the
// in-cluster copy unless asked to.
func applySecurityRequirementsCeiling(flagValue string, scoringConfig *scoring.Config, logger *log.Logger) error {
	switch ceiling := strings.TrimSpace(flagValue); {
	case strings.EqualFold(ceiling, config.SecurityRequirementsCeilingConfigMap):
		if scoringConfig.SecurityRequirementsCeilingFromConfigMap() {
			logger.Info("applied ConfigMap security requirements ceiling %s", scoringConfig.SecurityRequirementsCeiling)
		} else {
			logger.Warn("--security-requirements-ceiling configmap was passed but the ConfigMap declares no securityRequirementsCeiling")
			if scoringConfig.SecurityRequirementsCeiling != "" {
				logger.Info("applied configured security requirements ceiling %s", scoringConfig.SecurityRequirementsCeiling)
			}
		}
	case ceiling != "":
		if err := scoringConfig.SetRuntimeSecurityRequirementsCeiling(ceiling); err != nil {
			return fmt.Errorf("invalid --security-requirements-ceiling: %w", err)
		}
		logger.Info("applied runtime security requirements ceiling %s", scoringConfig.SecurityRequirementsCeiling)
	default:
		if discarded := scoringConfig.DiscardConfigMapSecurityRequirementsCeiling(); discarded != "" {
			logger.Info("ignoring ConfigMap securityRequirementsCeiling %s; pass --security-requirements-ceiling configmap to apply it", discarded)
		}
		if scoringConfig.SecurityRequirementsCeiling != "" {
			logger.Info("applied configured security requirements ceiling %s", scoringConfig.SecurityRequirementsCeiling)
		}
	}
	return nil
}

func logIncompatibleClusterConfig(logger *log.Logger, err error) {
	logger.Error(
		"cluster FedRAMP ConfigMap is invalid, incompatible, or uses an unsupported older format: %v. Update or regenerate it with securityImpactProfile values (direct CR/IR/AR vectors, governed <disclosure>.<trusted-change>.<dependency> decision traces, or named archetypes) and reassessed values. For AI-assisted migration, use %s",
		err,
		vdrConfigMapAIHelpURL,
	)
}

func writeK8sComplianceReport(stdout io.Writer, path, format string, scanReport k8scompliance.Report) error {
	writer := stdout
	var file *os.File
	if path != "" {
		var err error
		file, err = os.Create(path)
		if err != nil {
			return err
		}
		defer file.Close()
		writer = file
	}
	switch format {
	case config.FormatJSON:
		return k8scompliance.RenderJSON(writer, scanReport)
	case config.FormatTable:
		return k8scompliance.RenderTable(writer, scanReport)
	default:
		return fmt.Errorf("unsupported Kubernetes compliance output format %q", format)
	}
}

func writePrimaryReport(stdout io.Writer, path, format string, scanReport model.Report) error {
	writer := stdout
	var file *os.File
	if path != "" {
		var err error
		file, err = os.Create(path)
		if err != nil {
			return err
		}
		defer file.Close()
		writer = file
	}
	switch format {
	case config.FormatJSON:
		return report.RenderJSON(writer, scanReport)
	case config.FormatTable:
		return report.RenderTable(writer, scanReport)
	case config.FormatCycloneDX:
		return report.RenderCycloneDX(writer, scanReport)
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}

func writeHTMLReport(path, templatePath string, scanReport model.Report) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return report.RenderHTML(file, scanReport, templatePath)
}

func enrichmentWarnings(warnings []enrich.Warning) []string {
	messages := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		messages = append(messages, warning.String())
	}
	return messages
}

func scannerWarnings(warnings []scanner.Warning) []string {
	messages := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		messages = append(messages, warningText(warning))
	}
	return messages
}

func warningText(warning scanner.Warning) string {
	if warning.ImageRef == "" {
		return warning.Message
	}
	if warning.Platform != "" {
		return fmt.Sprintf("%s (%s): %s", warning.ImageRef, warning.Platform, warning.Message)
	}
	return fmt.Sprintf("%s: %s", warning.ImageRef, warning.Message)
}

func failedImageScans(warnings []scanner.Warning) []model.FailedImageScan {
	var scans []model.FailedImageScan
	for _, warning := range warnings {
		if warning.ImageRef != "" && !warning.Skipped {
			scans = append(scans, model.FailedImageScan{ImageRef: warning.ImageRef, Platform: warning.Platform})
		}
	}
	return scans
}

func skippedImageScans(warnings []scanner.Warning) []model.FailedImageScan {
	var scans []model.FailedImageScan
	for _, warning := range warnings {
		if warning.ImageRef != "" && warning.Skipped {
			scans = append(scans, model.FailedImageScan{ImageRef: warning.ImageRef, Platform: warning.Platform})
		}
	}
	return scans
}

// failedImageRefs returns the image refs of warnings that represent a failed
// image scan, excluding warning-only skips.
func failedImageRefs(warnings []scanner.Warning) []string {
	var refs []string
	for _, warning := range warnings {
		if warning.ImageRef != "" && !warning.Skipped {
			refs = append(refs, warning.ImageRef)
		}
	}
	return refs
}

func skippedImageRefs(warnings []scanner.Warning) []string {
	var refs []string
	for _, warning := range warnings {
		if warning.ImageRef != "" && warning.Skipped {
			refs = append(refs, warning.ImageRef)
		}
	}
	return refs
}

// inventoryImageRefs returns the de-duplicated image references in the inventory.
func inventoryImageRefs(inventory *model.Inventory) []string {
	if inventory == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(inventory.Images))
	refs := make([]string, 0, len(inventory.Images))
	for _, image := range inventory.Images {
		if image.ImageRef == "" {
			continue
		}
		if _, ok := seen[image.ImageRef]; ok {
			continue
		}
		seen[image.ImageRef] = struct{}{}
		refs = append(refs, image.ImageRef)
	}
	return refs
}
