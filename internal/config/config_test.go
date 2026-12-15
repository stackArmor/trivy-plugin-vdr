package config

import (
	"bytes"
	"errors"
	"flag"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	cfg, err := Parse([]string{"k8s"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	wantCacheDir := filepath.Join(home, ".cache", "trivy", "vdr")
	if cfg.Source != "k8s" {
		t.Fatalf("Source = %q, want k8s", cfg.Source)
	}
	if cfg.AllNamespaces != true {
		t.Fatalf("AllNamespaces = %v, want true", cfg.AllNamespaces)
	}
	if cfg.IncludeZeroDaemonSets != false {
		t.Fatalf("IncludeZeroDaemonSets = %v, want false", cfg.IncludeZeroDaemonSets)
	}
	if cfg.Format != "json" {
		t.Fatalf("Format = %q, want json", cfg.Format)
	}
	if cfg.View != "findings" {
		t.Fatalf("View = %q, want findings", cfg.View)
	}
	if cfg.CacheDir != wantCacheDir {
		t.Fatalf("CacheDir = %q, want %q", cfg.CacheDir, wantCacheDir)
	}
	if cfg.Timeout != 30*time.Minute {
		t.Fatalf("Timeout = %v, want 30m", cfg.Timeout)
	}
	if cfg.MinSeverity != "" {
		t.Fatalf("MinSeverity = %q, want empty", cfg.MinSeverity)
	}
	if cfg.MinEPSS != -1 {
		t.Fatalf("MinEPSS = %v, want -1", cfg.MinEPSS)
	}
	if cfg.ImageSrc != "remote" {
		t.Fatalf("ImageSrc = %q, want remote", cfg.ImageSrc)
	}
	if !cfg.GoBinaryFilter {
		t.Fatal("GoBinaryFilter = false, want true by default")
	}
	if cfg.ParallelScans != 5 {
		t.Fatalf("ParallelScans = %d, want 5", cfg.ParallelScans)
	}
	if cfg.CacheCleanup != "auto" {
		t.Fatalf("CacheCleanup = %q, want auto", cfg.CacheCleanup)
	}
	if cfg.CacheMinFreeGB != 10 {
		t.Fatalf("CacheMinFreeGB = %d, want 10", cfg.CacheMinFreeGB)
	}
	if cfg.CacheMinFreePercent != 10 {
		t.Fatalf("CacheMinFreePercent = %d, want 10", cfg.CacheMinFreePercent)
	}
	if cfg.HTMLOutput != "" || cfg.HTMLTemplate != "" {
		t.Fatalf("HTMLOutput/HTMLTemplate = %q/%q, want empty", cfg.HTMLOutput, cfg.HTMLTemplate)
	}
	if cfg.SecurityRequirementsCeiling != "" {
		t.Fatalf("SecurityRequirementsCeiling = %q, want empty", cfg.SecurityRequirementsCeiling)
	}
	if cfg.SkipEnrichment || cfg.RefreshEnrichment || cfg.SkipExposure || cfg.Debug {
		t.Fatalf("SkipEnrichment/RefreshEnrichment/SkipExposure/Debug = %v/%v/%v/%v, want all false", cfg.SkipEnrichment, cfg.RefreshEnrichment, cfg.SkipExposure, cfg.Debug)
	}
	if cfg.IncludeChainTaxonomy {
		t.Fatal("IncludeChainTaxonomy = true, want false by default")
	}
	if cfg.SkipRegistryAuth || cfg.NoGcloudAuth || cfg.NoECRAuth || cfg.Quiet {
		t.Fatalf("registry auth/quiet flags = %v/%v/%v/%v, want all false", cfg.SkipRegistryAuth, cfg.NoGcloudAuth, cfg.NoECRAuth, cfg.Quiet)
	}
	if !cfg.Dedupe {
		t.Fatal("Dedupe = false, want true")
	}
}

func TestParseK8sComplianceDefaultsToTableAndSeparateOutputContract(t *testing.T) {
	cfg, err := Parse([]string{"k8s-compliance"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Source != SourceK8sCompliance {
		t.Fatalf("Source = %q, want %q", cfg.Source, SourceK8sCompliance)
	}
	if cfg.Format != FormatTable {
		t.Fatalf("Format = %q, want %q", cfg.Format, FormatTable)
	}
	if cfg.GoBinaryFilter {
		t.Fatal("GoBinaryFilter = true for a compliance scan")
	}
	if !cfg.AllNamespaces {
		t.Fatal("AllNamespaces = false, want true")
	}
}

func TestParseK8sComplianceAcceptsJSONAndNamespace(t *testing.T) {
	cfg, err := Parse([]string{"k8s-compliance", "--namespace", "prod", "--format", "json"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Format != FormatJSON || cfg.AllNamespaces || !reflect.DeepEqual(cfg.Namespaces, []string{"prod"}) {
		t.Fatalf("config = %#v", cfg)
	}
}

func TestParseK8sComplianceRejectsVulnerabilityReportFlags(t *testing.T) {
	for _, args := range [][]string{
		{"k8s-compliance", "--view", "resources"},
		{"k8s-compliance", "--include-chain-taxonomy"},
		{"k8s-compliance", "--format", "cyclonedx"},
	} {
		if _, err := Parse(args); err == nil {
			t.Fatalf("Parse(%#v) returned nil error", args)
		}
	}
}

func TestParseNoDedupe(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--no-dedupe"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Dedupe {
		t.Fatal("Dedupe = true, want false with --no-dedupe")
	}
}

func TestParseSecurityRequirementsCeiling(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"--security-requirements-ceiling", "cr-m_ir-h_ar-l",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.SecurityRequirementsCeiling != "cr-m_ir-h_ar-l" {
		t.Fatalf("SecurityRequirementsCeiling = %q", cfg.SecurityRequirementsCeiling)
	}
}

func TestParseRegistryAuthAndLogFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"--skip-registry-auth",
		"--no-gcloud-auth",
		"--no-ecr-auth",
		"--gcp-impersonate-service-account", "vdr-reader@example.iam.gserviceaccount.com",
		"--aws-role-arn", "arn:aws:iam::123456789012:role/VDRReadOnly",
		"--quiet",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.SkipRegistryAuth || !cfg.NoGcloudAuth || !cfg.NoECRAuth || !cfg.Quiet {
		t.Fatalf("flags = %v/%v/%v/%v, want all true", cfg.SkipRegistryAuth, cfg.NoGcloudAuth, cfg.NoECRAuth, cfg.Quiet)
	}
	if cfg.GCPImpersonateServiceAccount != "vdr-reader@example.iam.gserviceaccount.com" {
		t.Fatalf("GCPImpersonateServiceAccount = %q", cfg.GCPImpersonateServiceAccount)
	}
	if cfg.AWSRoleARN != "arn:aws:iam::123456789012:role/VDRReadOnly" {
		t.Fatalf("AWSRoleARN = %q", cfg.AWSRoleARN)
	}
}

func TestParseShortAliases(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"-f", "table",
		"-o", "report.json",
		"-q",
		"-t", "45s",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Format != FormatTable {
		t.Fatalf("Format = %q, want %q", cfg.Format, FormatTable)
	}
	if cfg.Output != "report.json" {
		t.Fatalf("Output = %q, want report.json", cfg.Output)
	}
	if !cfg.Quiet {
		t.Fatal("Quiet = false, want true")
	}
	if cfg.Timeout != 45*time.Second {
		t.Fatalf("Timeout = %v, want 45s", cfg.Timeout)
	}
}

func TestParseVEXOCIRegistries(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"--vex-oci-registries", "registry.example.com, ghcr.io/acme",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	want := []string{"registry.example.com", "ghcr.io/acme"}
	if !reflect.DeepEqual(cfg.VEXOCIRegistries, want) {
		t.Fatalf("VEXOCIRegistries = %#v, want %#v", cfg.VEXOCIRegistries, want)
	}
}

func TestParseOCIVEXIncludedAliases(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "long", args: []string{"k8s", "--oci-vex-included"}},
		{name: "short", args: []string{"k8s", "-O"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(tt.args)
			if err != nil {
				t.Fatalf("Parse returned error: %v", err)
			}
			if !cfg.OCIVEXIncluded {
				t.Fatal("OCIVEXIncluded = false, want true")
			}
		})
	}
}

func TestParseScanAndCacheFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"--image-src", "remote,local",
		"--go-binary-filter=false",
		"--parallel-scans", "3",
		"--cache-cleanup", "always",
		"--cache-min-free-gb", "0",
		"--cache-min-free-percent", "25",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	if cfg.ImageSrc != "remote,local" {
		t.Fatalf("ImageSrc = %q, want remote,local", cfg.ImageSrc)
	}
	if cfg.GoBinaryFilter {
		t.Fatal("GoBinaryFilter = true, want false with --go-binary-filter=false")
	}
	if cfg.ParallelScans != 3 {
		t.Fatalf("ParallelScans = %d, want 3", cfg.ParallelScans)
	}
	if cfg.CacheCleanup != "always" {
		t.Fatalf("CacheCleanup = %q, want always", cfg.CacheCleanup)
	}
	if cfg.CacheMinFreeGB != 0 {
		t.Fatalf("CacheMinFreeGB = %d, want 0", cfg.CacheMinFreeGB)
	}
	if cfg.CacheMinFreePercent != 25 {
		t.Fatalf("CacheMinFreePercent = %d, want 25", cfg.CacheMinFreePercent)
	}
}

func TestParseRefreshEnrichment(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--refresh-enrichment"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.RefreshEnrichment {
		t.Fatal("RefreshEnrichment = false, want true")
	}
}

func TestParseIncludeChainTaxonomy(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--include-chain-taxonomy"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.IncludeChainTaxonomy {
		t.Fatal("IncludeChainTaxonomy = false, want true")
	}
}

func TestParseHTMLReportFlags(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--html-output", "report.html", "--html-template", "template.html"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.HTMLOutput != "report.html" {
		t.Fatalf("HTMLOutput = %q, want report.html", cfg.HTMLOutput)
	}
	if cfg.HTMLTemplate != "template.html" {
		t.Fatalf("HTMLTemplate = %q, want template.html", cfg.HTMLTemplate)
	}
}

func TestParseNamespaceFlags(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--namespace", "prod", "--namespace", "dev"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	if cfg.AllNamespaces {
		t.Fatal("AllNamespaces = true, want false")
	}
	if !reflect.DeepEqual(cfg.Namespaces, []string{"prod", "dev"}) {
		t.Fatalf("Namespaces = %#v, want prod/dev", cfg.Namespaces)
	}
}

func TestParseNamespaceShortAlias(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "-n", "prod", "-n", "dev"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	if cfg.AllNamespaces {
		t.Fatal("AllNamespaces = true, want false")
	}
	if !reflect.DeepEqual(cfg.Namespaces, []string{"prod", "dev"}) {
		t.Fatalf("Namespaces = %#v, want prod/dev", cfg.Namespaces)
	}
}

func TestParseNamespaceAcceptsCommaSeparatedValues(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--namespace", "prod, dev", "-n", "stage"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	if cfg.AllNamespaces {
		t.Fatal("AllNamespaces = true, want false")
	}
	if !reflect.DeepEqual(cfg.Namespaces, []string{"prod", "dev", "stage"}) {
		t.Fatalf("Namespaces = %#v, want prod/dev/stage", cfg.Namespaces)
	}
}

func TestParseExcludeNamespace(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    []string
		wantErr string
	}{
		{
			name: "comma separated",
			args: []string{"k8s", "--exclude-namespace", "kube-system,monitoring"},
			want: []string{"kube-system", "monitoring"},
		},
		{
			name: "repeated flag",
			args: []string{"k8s", "--exclude-namespace", "kube-system", "--exclude-namespace", "monitoring"},
			want: []string{"kube-system", "monitoring"},
		},
		{
			name: "alias exclude-namespaces",
			args: []string{"k8s", "--exclude-namespaces", "kube-system,monitoring"},
			want: []string{"kube-system", "monitoring"},
		},
		{
			name: "combined with namespace",
			args: []string{"k8s", "--namespace", "prod,dev", "--exclude-namespace", "dev"},
			want: []string{"dev"},
		},
		{
			name:    "invalid namespace name",
			args:    []string{"k8s", "--exclude-namespace", "INVALID_NAME"},
			wantErr: "invalid namespace",
		},
		{
			name:    "disallowed on cloudrun",
			args:    []string{"cloudrun", "--project", "my-project", "--region", "us-central1", "--exclude-namespace", "kube-system"},
			wantErr: "--exclude-namespace is only valid for sources k8s and k8s-compliance",
		},
		{
			name:    "disallowed on ecs",
			args:    []string{"ecs", "--region", "us-east-1", "--exclude-namespace", "kube-system"},
			wantErr: "--exclude-namespace is only valid for sources k8s and k8s-compliance",
		},
		{
			name:    "disallowed on image",
			args:    []string{"image", "--exclude-namespace", "kube-system", "alpine:3.18"},
			wantErr: "--exclude-namespace is only valid for sources k8s and k8s-compliance",
		},
		{
			name:    "disallowed on helm",
			args:    []string{"helm", "./chart", "--exclude-namespace", "kube-system"},
			wantErr: "--exclude-namespace is only valid for sources k8s and k8s-compliance",
		},
		{
			name: "allowed on k8s-compliance",
			args: []string{"k8s-compliance", "--exclude-namespace", "kube-system"},
			want: []string{"kube-system"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(tt.args)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Parse(%v) expected error containing %q, got nil", tt.args, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Parse(%v) error = %q, want substr %q", tt.args, err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%v) unexpected error: %v", tt.args, err)
			}
			if !reflect.DeepEqual(cfg.ExcludeNamespaces, tt.want) {
				t.Fatalf("Parse(%v) ExcludeNamespaces = %v, want %v", tt.args, cfg.ExcludeNamespaces, tt.want)
			}
		})
	}
}

func TestParseCloudRunSourceRequiresProjectAndRegion(t *testing.T) {
	_, err := Parse([]string{"cloudrun"})
	if err == nil || !strings.Contains(err.Error(), "--project") {
		t.Fatalf("error = %v, want missing project", err)
	}

	_, err = Parse([]string{"cloudrun", "--project", "armory-gss-prod"})
	if err == nil || !strings.Contains(err.Error(), "--region") {
		t.Fatalf("error = %v, want missing region", err)
	}
}

func TestParseCloudRunSource(t *testing.T) {
	cfg, err := Parse([]string{
		"cloudrun",
		"--project", "armory-gss-prod",
		"--region", "us-east4",
		"--region", "us-central1",
		"--view", "resources",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Source != SourceCloudRun {
		t.Fatalf("Source = %q, want %q", cfg.Source, SourceCloudRun)
	}
	if cfg.Project != "armory-gss-prod" {
		t.Fatalf("Project = %q", cfg.Project)
	}
	if !reflect.DeepEqual(cfg.Regions, []string{"us-east4", "us-central1"}) {
		t.Fatalf("Regions = %#v", cfg.Regions)
	}
	if cfg.View != "resources" {
		t.Fatalf("View = %q", cfg.View)
	}
}

func TestParseRegionAcceptsCommaSeparatedValues(t *testing.T) {
	cfg, err := Parse([]string{
		"cloudrun",
		"--project", "armory-gss-prod",
		"--region", "us-east4, us-central1",
		"--region", "us-west1",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !reflect.DeepEqual(cfg.Regions, []string{"us-east4", "us-central1", "us-west1"}) {
		t.Fatalf("Regions = %#v", cfg.Regions)
	}
}

func TestParseCloudRunRejectsKubernetesNamespaceFlags(t *testing.T) {
	_, err := Parse([]string{"cloudrun", "--project", "p", "--region", "us-east4", "--namespace", "default"})
	if err == nil || !strings.Contains(err.Error(), "--namespace") {
		t.Fatalf("error = %v, want namespace rejection", err)
	}
}

func TestParseECSSourceRequiresRegion(t *testing.T) {
	_, err := Parse([]string{"ecs"})
	if err == nil || !strings.Contains(err.Error(), "--region") {
		t.Fatalf("error = %v, want missing region", err)
	}
}

func TestParseECSSource(t *testing.T) {
	cfg, err := Parse([]string{
		"ecs",
		"--region", "us-gov-west-1",
		"--region", "us-east-1",
		"--view", "resources",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Source != SourceECS {
		t.Fatalf("Source = %q, want %q", cfg.Source, SourceECS)
	}
	if !reflect.DeepEqual(cfg.Regions, []string{"us-gov-west-1", "us-east-1"}) {
		t.Fatalf("Regions = %#v", cfg.Regions)
	}
	if cfg.View != "resources" {
		t.Fatalf("View = %q", cfg.View)
	}
	if cfg.ECSTaskDefinitionScope != ECSTaskDefinitionScopeInUse {
		t.Fatalf("ECSTaskDefinitionScope = %q, want %q", cfg.ECSTaskDefinitionScope, ECSTaskDefinitionScopeInUse)
	}
}

func TestParseECSTaskDefinitionScope(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want string
	}{
		{arg: "in-use", want: ECSTaskDefinitionScopeInUse},
		{arg: "latest", want: ECSTaskDefinitionScopeLatest},
		{arg: "all", want: ECSTaskDefinitionScopeAll},
		{arg: " LATEST ", want: ECSTaskDefinitionScopeLatest},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			cfg, err := Parse([]string{"ecs", "--region", "us-east-1", "--task-definition-scope", tc.arg})
			if err != nil {
				t.Fatalf("Parse returned error: %v", err)
			}
			if cfg.ECSTaskDefinitionScope != tc.want {
				t.Fatalf("ECSTaskDefinitionScope = %q, want %q", cfg.ECSTaskDefinitionScope, tc.want)
			}
		})
	}

	if _, err := Parse([]string{"ecs", "--region", "us-east-1", "--task-definition-scope", "running"}); err == nil || !strings.Contains(err.Error(), "invalid task-definition-scope") {
		t.Fatalf("error = %v, want invalid task-definition-scope", err)
	}

	for _, args := range [][]string{
		{"k8s", "--task-definition-scope", "latest"},
		{"k8s-compliance", "--task-definition-scope", "latest"},
		{"cloudrun", "--project", "p", "--region", "us-east4", "--task-definition-scope", "latest"},
		{"lambda", "--region", "us-east-1", "--task-definition-scope", "latest"},
		{"image", "--task-definition-scope", "latest", "nginx:1.25"},
		{"helm", "./chart", "--task-definition-scope", "latest"},
		{"swarm", "--services-file", "services.json", "--context-name", "swarm/prod", "--task-definition-scope", "latest"},
	} {
		t.Run("rejected on "+args[0], func(t *testing.T) {
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), "--task-definition-scope") {
				t.Fatalf("error = %v, want --task-definition-scope rejection", err)
			}
		})
	}

	if _, err := Parse([]string{"ecs", "--region", "us-east-1", "--task-definitions", "latest"}); err == nil || !strings.Contains(err.Error(), "--task-definition-scope") {
		t.Fatalf("typo suggestion error = %v, want --task-definition-scope suggestion", err)
	}

	var helpOut bytes.Buffer
	_, err := ParseWithOutput([]string{"ecs", "--help"}, &helpOut)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help error = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(helpOut.String(), "--task-definition-scope SCOPE") {
		t.Fatalf("ecs help output missing --task-definition-scope:\n%s", helpOut.String())
	}
}

func TestParseECSRejectsKubernetesAndCloudRunFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "namespace", args: []string{"ecs", "--region", "us-east-1", "--namespace", "default"}, want: "--namespace"},
		{name: "all namespaces", args: []string{"ecs", "--region", "us-east-1", "--all-namespaces"}, want: "--all-namespaces"},
		{name: "include zero daemonsets", args: []string{"ecs", "--region", "us-east-1", "--include-zero-daemonsets"}, want: "--include-zero-daemonsets"},
		{name: "project", args: []string{"ecs", "--region", "us-east-1", "--project", "p"}, want: "--project"},
		{name: "include functions", args: []string{"ecs", "--region", "us-east-1", "--include-functions"}, want: "--include-functions"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %s rejection", err, tt.want)
			}
		})
	}
}

func TestParseCloudRunIncludeFunctions(t *testing.T) {
	cfg, err := Parse([]string{"cloudrun", "--project", "p", "--region", "us-east4"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.IncludeFunctions {
		t.Fatalf("IncludeFunctions = true, want false by default")
	}

	cfg, err = Parse([]string{"cloudrun", "--project", "p", "--region", "us-east4", "--include-functions"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.IncludeFunctions {
		t.Fatalf("IncludeFunctions = false, want true")
	}
}

func TestParseAllowsGlobalFlagsBeforeAndAfterK8sSource(t *testing.T) {
	cfg, err := Parse([]string{"--format", "table", "k8s", "--view", "resources", "--timeout", "45s"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}

	if cfg.Source != "k8s" {
		t.Fatalf("Source = %q, want k8s", cfg.Source)
	}
	if cfg.Format != "table" {
		t.Fatalf("Format = %q, want table", cfg.Format)
	}
	if cfg.View != "resources" {
		t.Fatalf("View = %q, want resources", cfg.View)
	}
	if cfg.Timeout != 45*time.Second {
		t.Fatalf("Timeout = %v, want 45s", cfg.Timeout)
	}
}

func TestParseRequiresSource(t *testing.T) {
	_, err := Parse([]string{})
	if err == nil {
		t.Fatal("Parse returned nil error, want source required error")
	}
	if !strings.Contains(err.Error(), "source") {
		t.Fatalf("error = %q, want source context", err.Error())
	}
}

func TestParseShowsHelpAfterRootFlags(t *testing.T) {
	_, err := Parse([]string{"--debug", "--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Parse error = %v, want flag.ErrHelp", err)
	}
}

func TestParseRejectsExtraK8sPositionalArguments(t *testing.T) {
	_, err := Parse([]string{"k8s", "positional"})
	if err == nil {
		t.Fatal("Parse returned nil error, want unexpected positional argument error")
	}
	if !strings.Contains(err.Error(), "unexpected argument") || !strings.Contains(err.Error(), "positional") {
		t.Fatalf("error = %q, want unexpected argument context", err.Error())
	}
}

func TestParseUnknownRootFlagReportsFlagError(t *testing.T) {
	_, err := Parse([]string{"--unknown", "value", "k8s"})
	if err == nil {
		t.Fatal("Parse returned nil error, want unknown flag error")
	}
	if !strings.Contains(err.Error(), "flag provided but not defined") || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("error = %q, want unknown flag context", err.Error())
	}
	if strings.Contains(err.Error(), `unknown source "value"`) {
		t.Fatalf("error = %q, want flag error instead of source misclassification", err.Error())
	}
}

func TestParseUnknownFlagSuggestsKnownFlag(t *testing.T) {
	tests := []struct {
		arg  string
		want string
	}{
		{"--namespaces", "--namespace"},
		{"--exclude-ns", "--exclude-namespace"},
		{"--exclude_namespace", "--exclude-namespace"},
		{"--exclude_namespaces", "--exclude-namespace"},
	}

	for _, tt := range tests {
		_, err := Parse([]string{"k8s", tt.arg, "default"})
		if err == nil {
			t.Fatalf("Parse with %s returned nil error, want unknown flag error", tt.arg)
		}
		if !strings.Contains(err.Error(), "flag provided but not defined") ||
			!strings.Contains(err.Error(), tt.arg) ||
			!strings.Contains(err.Error(), "did you mean "+tt.want) {
			t.Fatalf("error = %q, want suggestion %s", err.Error(), tt.want)
		}
	}
}

func TestParseReachabilityOnly(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--reachability-only"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.ReachabilityOnly {
		t.Fatal("ReachabilityOnly = false, want true")
	}
	if cfg.GoBinaryFilter {
		t.Fatal("GoBinaryFilter = true for a reachability-only report")
	}
	if cfg.View != ViewResources {
		t.Fatalf("View = %q, want resources", cfg.View)
	}
}

func TestParseReachabilityOnlyRejectsSkipExposure(t *testing.T) {
	_, err := Parse([]string{"k8s", "--reachability-only", "--skip-exposure"})
	if err == nil {
		t.Fatal("Parse returned nil error, want conflicting exposure flags error")
	}
	if !strings.Contains(err.Error(), "reachability-only") || !strings.Contains(err.Error(), "skip-exposure") {
		t.Fatalf("error = %q, want reachability-only/skip-exposure context", err.Error())
	}
}

func TestParseReachabilityOnlyRejectsChainTaxonomy(t *testing.T) {
	_, err := Parse([]string{"k8s", "--reachability-only", "--include-chain-taxonomy"})
	if err == nil {
		t.Fatal("Parse returned nil error, want chain taxonomy conflict")
	}
	if !strings.Contains(err.Error(), "reachability-only") || !strings.Contains(err.Error(), "include-chain-taxonomy") {
		t.Fatalf("error = %q, want reachability-only/include-chain-taxonomy context", err.Error())
	}
}

func TestParseScanReachabilityOnly(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--scan-reachability-only"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if !cfg.ScanReachabilityOnly {
		t.Fatal("ScanReachabilityOnly = false, want true")
	}
	if cfg.SkipEnrichment {
		t.Fatal("SkipEnrichment = true, want flag to preserve the user setting and suppress enrichment in execution")
	}
}

func TestParseScanReachabilityOnlyRejectsConflictingFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "skip exposure", args: []string{"k8s", "--scan-reachability-only", "--skip-exposure"}, want: "skip-exposure"},
		{name: "html output", args: []string{"k8s", "--scan-reachability-only", "--html-output", "report.html"}, want: "html-output"},
		{name: "html template", args: []string{"k8s", "--scan-reachability-only", "--html-template", "template.html"}, want: "html-template"},
		{name: "min epss", args: []string{"k8s", "--scan-reachability-only", "--min-epss", "0.5"}, want: "min-epss"},
		{name: "chain taxonomy", args: []string{"k8s", "--scan-reachability-only", "--include-chain-taxonomy"}, want: "include-chain-taxonomy"},
		{name: "reachability only", args: []string{"k8s", "--scan-reachability-only", "--reachability-only"}, want: "reachability-only"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.args)
			if err == nil {
				t.Fatal("Parse returned nil error, want conflict error")
			}
			if !strings.Contains(err.Error(), "scan-reachability-only") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want scan-reachability-only/%s context", err.Error(), tt.want)
			}
		})
	}
}

func TestParseImageSource(t *testing.T) {
	cfg, err := Parse([]string{"image", "--parallel-scans", "2", "gcr.io/example/app:v1", "nginx:1.25"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Source != SourceImage {
		t.Fatalf("Source = %q, want %q", cfg.Source, SourceImage)
	}
	if !reflect.DeepEqual(cfg.ImageRefs, []string{"gcr.io/example/app:v1", "nginx:1.25"}) {
		t.Fatalf("ImageRefs = %#v", cfg.ImageRefs)
	}
	if cfg.ParallelScans != 2 {
		t.Fatalf("ParallelScans = %d, want 2", cfg.ParallelScans)
	}
}

func TestParseImageSourceRequiresImage(t *testing.T) {
	_, err := Parse([]string{"image"})
	if err == nil {
		t.Fatal("Parse returned nil error, want image requirement error")
	}
	if !strings.Contains(err.Error(), "image reference") {
		t.Fatalf("error = %q, want image reference context", err.Error())
	}
}

func TestParseImageSourceRejectsReachabilityOnly(t *testing.T) {
	_, err := Parse([]string{"image", "--reachability-only", "nginx:1.25"})
	if err == nil {
		t.Fatal("Parse returned nil error, want reachability-only rejection")
	}
	if !strings.Contains(err.Error(), "reachability-only") || !strings.Contains(err.Error(), "image") {
		t.Fatalf("error = %q, want reachability-only/image context", err.Error())
	}
}

func TestParseImageSourceRejectsScanReachabilityOnly(t *testing.T) {
	_, err := Parse([]string{"image", "--scan-reachability-only", "nginx:1.25"})
	if err == nil {
		t.Fatal("Parse returned nil error, want scan-reachability-only rejection")
	}
	if !strings.Contains(err.Error(), "scan-reachability-only") || !strings.Contains(err.Error(), "image") {
		t.Fatalf("error = %q, want scan-reachability-only/image context", err.Error())
	}
}

func TestParseImageSourceRejectsClusterFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "namespace", args: []string{"image", "--namespace", "default", "nginx:1.25"}, want: "--namespace"},
		{name: "project", args: []string{"image", "--project", "p", "nginx:1.25"}, want: "--project"},
		{name: "region", args: []string{"image", "--region", "us-east4", "nginx:1.25"}, want: "--region"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.args)
			if err == nil {
				t.Fatal("Parse returned nil error, want source-specific flag rejection")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q context", err.Error(), tt.want)
			}
		})
	}
}

func TestParseHelmSourcePreservesValuesOrderAndFlagsAfterChart(t *testing.T) {
	cfg, err := Parse([]string{
		"helm", "oci://registry.example.com/charts/app",
		"-f", "values/base.yaml",
		"-f=values/region.yaml",
		"--values", "values/prod.yaml",
		"--chart-version", "1.2.3",
		"--namespace", "prod",
		"--release-name", "payments",
		"--format", "table",
		"--api-versions", "gateway.networking.k8s.io/v1",
		"--api-versions", "monitoring.coreos.com/v1",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Source != SourceHelm || cfg.Chart != "oci://registry.example.com/charts/app" {
		t.Fatalf("source/chart = %q/%q", cfg.Source, cfg.Chart)
	}
	if !reflect.DeepEqual(cfg.ValuesFiles, []string{"values/base.yaml", "values/region.yaml", "values/prod.yaml"}) {
		t.Fatalf("ValuesFiles = %#v", cfg.ValuesFiles)
	}
	if cfg.ChartVersion != "1.2.3" || cfg.ReleaseName != "payments" || cfg.Namespaces[0] != "prod" {
		t.Fatalf("Helm config = %#v", cfg)
	}
	if cfg.Format != FormatTable {
		t.Fatalf("Format = %q, want table", cfg.Format)
	}
	if !reflect.DeepEqual(cfg.APIVersions, []string{"gateway.networking.k8s.io/v1", "monitoring.coreos.com/v1"}) {
		t.Fatalf("APIVersions = %#v", cfg.APIVersions)
	}
}

func TestParseHelmIngressGatewayChart(t *testing.T) {
	cfg, err := Parse([]string{
		"helm", "./app",
		"--repo", "https://charts.example.com",
		"--ingress-chart", "oci://registry.example.com/charts/edge",
		"--ingress-chart-version", "2.0.0",
		"--ingress-values", "edge/base.yaml",
		"--ingress-values", "edge/prod.yaml",
		"--ingress-namespace", "edge-system",
		"--config-map", "vdr-fedramp.yaml",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.ChartRepo != "https://charts.example.com" || cfg.IngressChartVersion != "2.0.0" {
		t.Fatalf("remote chart config = %#v", cfg)
	}
	if cfg.IngressChart != "oci://registry.example.com/charts/edge" || cfg.IngressNamespace != "edge-system" {
		t.Fatalf("ingress chart config = %#v", cfg)
	}
	if !reflect.DeepEqual(cfg.IngressValuesFiles, []string{"edge/base.yaml", "edge/prod.yaml"}) {
		t.Fatalf("IngressValuesFiles = %#v", cfg.IngressValuesFiles)
	}
}

func TestParseHelmDefaults(t *testing.T) {
	cfg, err := Parse([]string{"helm", "./chart"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Namespaces[0] != "default" || cfg.AllNamespaces {
		t.Fatalf("namespace scope = %#v all=%v", cfg.Namespaces, cfg.AllNamespaces)
	}
	if cfg.ReleaseName != "vdr-scan" {
		t.Fatalf("ReleaseName = %q", cfg.ReleaseName)
	}
}

func TestParseHelmHelpDescribesIngressGatewayAndValuesAlias(t *testing.T) {
	var out strings.Builder
	_, err := ParseWithOutput([]string{"helm", "--help"}, &out)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Parse error = %v, want flag.ErrHelp", err)
	}
	for _, want := range []string{
		"-f, --values FILE",
		"Application chart:",
		"Ingress and Gateway chart:",
		"Ingress, ingress-controller, or Gateway",
		"API infrastructure",
		"rightmost file wins",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("Helm help missing %q:\n%s", want, out.String())
		}
	}
}

func TestParseHelmRejectsIngressOptionsWithoutChart(t *testing.T) {
	_, err := Parse([]string{"helm", "./chart", "--ingress-values", "edge.yaml"})
	if err == nil || !strings.Contains(err.Error(), "--ingress-chart") {
		t.Fatalf("error = %v, want ingress-chart requirement", err)
	}
}

func TestParseRejectsHelmFlagsForOtherSources(t *testing.T) {
	_, err := Parse([]string{"k8s", "--values", "values.yaml"})
	if err == nil || !strings.Contains(err.Error(), "source helm") {
		t.Fatalf("error = %v, want Helm-specific flag rejection", err)
	}
}

func TestParseK8sAcceptsSIPConfigMap(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--sip-config-map", "./vdr-fedramp.yaml"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.SIPConfigMap != "./vdr-fedramp.yaml" {
		t.Fatalf("SIPConfigMap = %q", cfg.SIPConfigMap)
	}
}

func TestParseRejectsSIPConfigMapForOtherSources(t *testing.T) {
	_, err := Parse([]string{"helm", "./chart", "--sip-config-map", "./vdr-fedramp.yaml"})
	if err == nil || !strings.Contains(err.Error(), "only valid for source k8s") {
		t.Fatalf("error = %v, want k8s-specific flag rejection", err)
	}
}

func TestParseRejectsConflictingNamespaceScope(t *testing.T) {
	_, err := Parse([]string{"k8s", "--namespace", "prod", "--all-namespaces"})
	if err == nil {
		t.Fatal("Parse returned nil error, want conflicting namespace scope error")
	}
	if !strings.Contains(err.Error(), "all-namespaces") {
		t.Fatalf("error = %q, want all-namespaces context", err.Error())
	}
}

func TestParseNamespaceRejectsInvalidNames(t *testing.T) {
	_, err := Parse([]string{"k8s", "--namespace", "bad/name"})
	if err == nil {
		t.Fatal("Parse returned nil error, want invalid namespace error")
	}
	if !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("error = %q, want namespace context", err.Error())
	}
}

func TestParseNamespaceRejectsNamesLongerThan63Characters(t *testing.T) {
	_, err := Parse([]string{"k8s", "--namespace", strings.Repeat("a", 64)})
	if err == nil {
		t.Fatal("Parse returned nil error, want namespace length error")
	}
	if !strings.Contains(err.Error(), "63") {
		t.Fatalf("error = %q, want max length context", err.Error())
	}
}

func TestParseRejectsInvalidFormat(t *testing.T) {
	_, err := Parse([]string{"k8s", "--format", "yaml"})
	if err == nil {
		t.Fatal("Parse returned nil error, want invalid format error")
	}
}

func TestParseNormalizesCaseInsensitiveEnums(t *testing.T) {
	cfg, err := Parse([]string{
		"k8s",
		"--format", "TABLE",
		"--view", "RESOURCES",
		"--cache-cleanup", "ALWAYS",
		"--min-severity", "critical",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Format != FormatTable {
		t.Fatalf("Format = %q, want %q", cfg.Format, FormatTable)
	}
	if cfg.View != ViewResources {
		t.Fatalf("View = %q, want %q", cfg.View, ViewResources)
	}
	if cfg.CacheCleanup != CacheCleanupAlways {
		t.Fatalf("CacheCleanup = %q, want %q", cfg.CacheCleanup, CacheCleanupAlways)
	}
	if cfg.MinSeverity != "CRITICAL" {
		t.Fatalf("MinSeverity = %q, want CRITICAL", cfg.MinSeverity)
	}
}

func TestParseAcceptsCycloneDXFormat(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--format", "cyclonedx"})
	if err != nil {
		t.Fatalf("Parse returned error for cyclonedx format: %v", err)
	}
	if cfg.Format != FormatCycloneDX {
		t.Fatalf("Format = %q, want %q", cfg.Format, FormatCycloneDX)
	}
}

func TestParseRejectsInvalidView(t *testing.T) {
	_, err := Parse([]string{"k8s", "--view", "clusters"})
	if err == nil {
		t.Fatal("Parse returned nil error, want invalid view error")
	}
}

func TestParseRejectsInvalidSeverity(t *testing.T) {
	_, err := Parse([]string{"k8s", "--min-severity", "SEVERE"})
	if err == nil {
		t.Fatal("Parse returned nil error, want invalid severity error")
	}
}

func TestParseTimeout(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--timeout", "45s"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.Timeout != 45*time.Second {
		t.Fatalf("Timeout = %v, want 45s", cfg.Timeout)
	}

	_, err = Parse([]string{"k8s", "--timeout", "eventually"})
	if err == nil {
		t.Fatal("Parse returned nil error, want invalid timeout error")
	}

	for _, value := range []string{"0s", "-1s"} {
		t.Run(value, func(t *testing.T) {
			_, err := Parse([]string{"k8s", "--timeout", value})
			if err == nil {
				t.Fatal("Parse returned nil error, want non-positive timeout error")
			}
		})
	}
}

func TestParseMinEPSS(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--min-epss", "0.72"})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if cfg.MinEPSS != 0.72 {
		t.Fatalf("MinEPSS = %v, want 0.72", cfg.MinEPSS)
	}

	for _, value := range []string{"-0.2", "1.2", "not-a-number", "NaN", "+Inf", "-Inf"} {
		t.Run(value, func(t *testing.T) {
			_, err := Parse([]string{"k8s", "--min-epss", value})
			if err == nil {
				t.Fatal("Parse returned nil error, want invalid min EPSS error")
			}
		})
	}
}

func TestParseRejectsInvalidScanAndCacheFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "zero parallel scans", args: []string{"k8s", "--parallel-scans", "0"}, want: "parallel-scans"},
		{name: "negative parallel scans", args: []string{"k8s", "--parallel-scans", "-1"}, want: "parallel-scans"},
		{name: "invalid cache cleanup", args: []string{"k8s", "--cache-cleanup", "sometimes"}, want: "cache-cleanup"},
		{name: "negative cache min free gb", args: []string{"k8s", "--cache-min-free-gb", "-1"}, want: "cache-min-free-gb"},
		{name: "negative cache min free percent", args: []string{"k8s", "--cache-min-free-percent", "-1"}, want: "cache-min-free-percent"},
		{name: "cache min free percent over 100", args: []string{"k8s", "--cache-min-free-percent", "101"}, want: "cache-min-free-percent"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.args)
			if err == nil {
				t.Fatal("Parse returned nil error, want invalid flag error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q context", err.Error(), tt.want)
			}
		})
	}
}

func TestParseRootHelpOrganizesSourcesFlagsAndExamples(t *testing.T) {
	var out strings.Builder
	_, err := ParseWithOutput([]string{"--help"}, &out)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Parse error = %v, want flag.ErrHelp", err)
	}
	help := out.String()
	for _, want := range []string{
		"Sources:",
		"k8s       Scan workloads",
		"k8s-compliance  Scan Kubernetes resources",
		"cloudrun  Scan Cloud Run",
		"enrich-report  Add embedded CAPEC/ATT&CK taxonomy evidence",
		"Examples:",
		"vdr k8s -n default --format table",
		"vdr cloudrun --project my-project --region us-east4 --reachability-only",
		"vdr image nginx:1.25 ghcr.io/acme/api:v2",
		"vdr enrich-report --input vdr.json --output vdr-enriched.json",
		"Common flags:",
		"-f, --format FORMAT",
		"-o, --output FILE",
		"vdr <source> --help",
		"For the helm source, -f means --values",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("help output missing %q:\n%s", want, help)
		}
	}
}

func TestParseK8sComplianceHelpShowsOnlyComplianceFlags(t *testing.T) {
	var out strings.Builder
	_, err := ParseWithOutput([]string{"k8s-compliance", "--help"}, &out)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Parse error = %v, want flag.ErrHelp", err)
	}
	help := out.String()
	for _, want := range []string{
		"Usage:\n  vdr k8s-compliance [flags]",
		"Kubernetes compliance scan:",
		"--min-severity SEVERITY",
		`output format: table or json (default "table")`,
		"Report output:",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("compliance help missing %q:\n%s", want, help)
		}
	}
	for _, unwanted := range []string{
		"Vulnerability scanning:",
		"--view VIEW",
		"--include-chain-taxonomy",
		"--html-output",
		"--parallel-scans",
	} {
		if strings.Contains(help, unwanted) {
			t.Fatalf("compliance help unexpectedly contains %q:\n%s", unwanted, help)
		}
	}
}

func TestParseSourceHelpOnlyShowsRelevantFlags(t *testing.T) {
	var out strings.Builder
	_, err := ParseWithOutput([]string{"k8s", "--help"}, &out)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Parse error = %v, want flag.ErrHelp", err)
	}
	help := out.String()
	for _, want := range []string{
		"Usage:\n  vdr k8s [flags]",
		"Kubernetes source:",
		"-n, --namespace NAMESPACE",
		"--sip-config-map FILE",
		"Private registries:",
		"workload imagePullSecrets",
		"local Docker config",
		"Exposure and scan modes:",
		"Vulnerability scanning:",
		"--include-chain-taxonomy",
		"Registry authentication and VEX:",
		"Cache management:",
		"Report output:",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("k8s help output missing %q:\n%s", want, help)
		}
	}
	for _, unwanted := range []string{"--project PROJECT", "--region REGION", "--values FILE", "--ingress-chart CHART"} {
		if strings.Contains(help, unwanted) {
			t.Fatalf("k8s help unexpectedly contains %q:\n%s", unwanted, help)
		}
	}
}

func TestParseSwarmRequiresServicesFileAndContextName(t *testing.T) {
	if _, err := Parse([]string{"swarm", "--context-name", "swarm/prod"}); err == nil || !strings.Contains(err.Error(), "--region is required for source swarm") {
		t.Fatalf("collecting from the cluster without a region: err = %v", err)
	}
	if _, err := Parse([]string{"swarm", "--services-file", "services.json"}); err == nil || !strings.Contains(err.Error(), "--context-name is required for source swarm") {
		t.Fatalf("missing context name err = %v", err)
	}
	cfg, err := Parse([]string{"swarm", "--services-file", "services.json", "--swarm-config", "vdr-fedramp.json", "--context-name", "swarm/prod"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Source != SourceSwarm || cfg.SwarmServicesFile != "services.json" || cfg.SwarmConfigFile != "vdr-fedramp.json" || cfg.ContextName != "swarm/prod" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestSwarmFlagsRejectedForOtherSources(t *testing.T) {
	for _, flagName := range []string{"--services-file", "--swarm-config", "--swarm-config-name"} {
		_, err := Parse([]string{"k8s", flagName, "x.json"})
		if err == nil || !strings.Contains(err.Error(), "only valid for source swarm") {
			t.Fatalf("%s with k8s: err = %v", flagName, err)
		}
	}
}

func TestParseSwarmRejectsKubernetesAndCloudFlags(t *testing.T) {
	base := []string{"swarm", "--services-file", "s.json", "--context-name", "swarm/prod"}
	for _, extra := range [][]string{{"--namespace", "a"}, {"--all-namespaces"}, {"--project", "p"}} {
		if _, err := Parse(append(append([]string{}, base...), extra...)); err == nil {
			t.Fatalf("%v should be rejected for swarm", extra)
		}
	}
	if _, err := Parse(append(append([]string{}, base...), "--reachability-only")); err != nil {
		t.Fatalf("--reachability-only should be allowed for swarm: %v", err)
	}
}

func TestSwarmHelpListsFlags(t *testing.T) {
	var out bytes.Buffer
	_, err := ParseWithOutput([]string{"swarm", "--help"}, &out)
	if err == nil {
		t.Fatal("expected flag.ErrHelp")
	}
	for _, want := range []string{"--services-file", "--swarm-config", "--swarm-config-name NAME", "--context-name"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("swarm help missing %s:\n%s", want, out.String())
		}
	}
}

func TestParseAWSProfile(t *testing.T) {
	cfg, err := Parse([]string{"ecs", "--region", "us-gov-west-1", "--aws-profile", "customer-prod", "--aws-role-arn", "arn:aws-us-gov:iam::111111111111:role/r"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.AWSProfile != "customer-prod" || cfg.AWSRoleARN != "arn:aws-us-gov:iam::111111111111:role/r" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestParseSwarmSSMMode(t *testing.T) {
	cfg, err := Parse([]string{"swarm", "--ssm-manager-tag", "swarm-node-type=manager", "--region", "us-gov-west-1", "--context-name", "swarm/prod", "--aws-role-arn", "arn:aws-us-gov:iam::111111111111:role/threatalert-dockerswarm-scan-role"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.SwarmSSMManagerTag != "swarm-node-type=manager" || len(cfg.Regions) != 1 {
		t.Fatalf("cfg = %+v", cfg)
	}
	if _, err := Parse([]string{"swarm", "--ssm-manager-tag", "swarm-node-type=manager", "--context-name", "swarm/prod"}); err == nil || !strings.Contains(err.Error(), "--region") {
		t.Fatalf("missing region err = %v", err)
	}
	if _, err := Parse([]string{"swarm", "--ssm-manager-tag", "swarm-node-type=manager", "--region", "us-gov-west-1", "--services-file", "s.json", "--context-name", "swarm/prod"}); err == nil || !strings.Contains(err.Error(), "either --services-file or --ssm-manager-tag") {
		t.Fatalf("both sources err = %v", err)
	}
	if _, err := Parse([]string{"swarm", "--ssm-manager-tag", "manager", "--region", "us-gov-west-1", "--context-name", "swarm/prod"}); err == nil || !strings.Contains(err.Error(), "key=value") {
		t.Fatalf("bad tag err = %v", err)
	}
	if _, err := Parse([]string{"k8s", "--ssm-manager-tag", "swarm-node-type=manager"}); err == nil || !strings.Contains(err.Error(), "only valid for source swarm") {
		t.Fatalf("k8s err = %v", err)
	}
}

func TestParseSwarmDefaultsToClusterCollection(t *testing.T) {
	cfg, err := Parse([]string{"swarm", "--region", "us-gov-west-1", "--context-name", "swarm/prod"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.SwarmSSMManagerTag != DefaultSwarmManagerTag || DefaultSwarmManagerTag != "swarm-node-type=manager" {
		t.Fatalf("manager tag = %q, want the default %q", cfg.SwarmSSMManagerTag, "swarm-node-type=manager")
	}
	if cfg.SwarmConfigName != "vdr-fedramp" {
		t.Fatalf("config name = %q, want vdr-fedramp", cfg.SwarmConfigName)
	}
	cfg, err = Parse([]string{"swarm", "--region", "us-gov-west-1", "--ssm-manager-tag", "role=swarm-manager", "--context-name", "swarm/prod"})
	if err != nil || cfg.SwarmSSMManagerTag != "role=swarm-manager" {
		t.Fatalf("explicit tag: cfg=%+v err=%v", cfg, err)
	}
	cfg, err = Parse([]string{"swarm", "--services-file", "s.json", "--context-name", "swarm/prod"})
	if err != nil || cfg.SwarmSSMManagerTag != "" {
		t.Fatalf("a services file must not collect over SSM: cfg=%+v err=%v", cfg, err)
	}
}

func TestParseSwarmConfigName(t *testing.T) {
	base := []string{"swarm", "--region", "us-gov-west-1", "--context-name", "swarm/test"}
	cfg, err := Parse(append(base, "--swarm-config-name", "platform-vdr-v2", "--swarm-config", "override.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SwarmConfigName != "platform-vdr-v2" || cfg.SwarmConfigFile != "override.yaml" {
		t.Fatalf("config name=%q file=%q", cfg.SwarmConfigName, cfg.SwarmConfigFile)
	}
	for _, name := range []string{"", "   "} {
		if _, err := Parse(append(base, "--swarm-config-name", name)); err == nil || !strings.Contains(err.Error(), "--swarm-config-name cannot be empty") {
			t.Fatalf("name %q: err = %v", name, err)
		}
	}
	_, err = Parse([]string{"swarm", "--services-file", "services.json", "--context-name", "swarm/test", "--swarm-config-name", "platform-vdr-v2"})
	if err == nil || !strings.Contains(err.Error(), "without --services-file") {
		t.Fatalf("offline config name: err = %v", err)
	}
}

func TestKubernetesDebugBundleFlag(t *testing.T) {
	cfg, err := Parse([]string{"k8s", "--debug-bundle", "support.zip", "--namespace", "default"})
	if err != nil || cfg.DebugBundle != "support.zip" || cfg.AllNamespaces {
		t.Fatalf("config=%+v err=%v", cfg, err)
	}
	for _, args := range [][]string{
		{"image", "--debug-bundle", "support.zip", "alpine:latest"},
		{"k8s-compliance", "--debug-bundle", "support.zip"},
		{"k8s", "--debug-bundle", "report.json", "--output", "./report.json"},
		{"k8s", "--debug-bundle", "report.html", "--html-output", "./report.html"},
	} {
		if _, err := Parse(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	var help bytes.Buffer
	_, err = ParseWithOutput([]string{"k8s", "--help"}, &help)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(help.String(), "--debug-bundle") {
		t.Fatalf("help missing flag: %s %v", help.String(), err)
	}
}
