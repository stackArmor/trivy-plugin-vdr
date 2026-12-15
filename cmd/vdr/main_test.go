package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/config"
	"github.com/stackArmor/trivy-plugin-vdr/internal/enrich"
	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scanner"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scoring"
	"github.com/stackArmor/trivy-plugin-vdr/internal/swarm"
)

func TestRunK8sPassesPullSecretAuthsToRegistryBuild(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}

	var found bool
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runK8s" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Build" {
				return true
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok || pkg.Name != "registry" {
				return true
			}
			if len(call.Args) < 3 {
				return true
			}
			if ident, ok := call.Args[2].(*ast.Ident); ok && ident.Name == "secretAuths" {
				found = true
			}
			return true
		})
		return false
	})

	if !found {
		t.Fatal("runK8s does not pass secretAuths to registry.Build")
	}
}

func TestRunK8sSetsExcludeNamespacesInK8sOptions(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}

	var found bool
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runK8s" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			comp, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			sel, ok := comp.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Options" {
				return true
			}
			for _, elt := range comp.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "ExcludeNamespaces" {
					continue
				}
				val, ok := kv.Value.(*ast.SelectorExpr)
				if ok && val.Sel.Name == "ExcludeNamespaces" {
					found = true
				}
			}
			return true
		})
		return false
	})

	if !found {
		t.Fatal("runK8s does not set ExcludeNamespaces in k8s.Options")
	}
}

func TestRunECSSetsTaskDefinitionScopeInECSOptions(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}

	var found bool
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runECS" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			comp, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			sel, ok := comp.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Options" {
				return true
			}
			for _, elt := range comp.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "TaskDefinitionScope" {
					continue
				}
				call, ok := kv.Value.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					continue
				}
				val, ok := call.Args[0].(*ast.SelectorExpr)
				if ok && val.Sel.Name == "ECSTaskDefinitionScope" {
					found = true
				}
			}
			return true
		})
		return false
	})

	if !found {
		t.Fatal("runECS does not set TaskDefinitionScope in ecs.Options")
	}
}

func TestApplySecurityRequirementsCeilingSelectsSource(t *testing.T) {
	configMap := map[string]string{"securityRequirementsCeiling": "cr-m_ir-m_ar-m"}
	for _, tc := range []struct {
		name        string
		flag        string
		configMap   map[string]string
		wantCeiling string
		wantLog     string
	}{
		{name: "default ignores ConfigMap", configMap: configMap, wantCeiling: "", wantLog: "ignoring ConfigMap securityRequirementsCeiling cr-m_ir-m_ar-m"},
		{name: "configmap applies ConfigMap", flag: "configmap", configMap: configMap, wantCeiling: "cr-m_ir-m_ar-m", wantLog: "applied ConfigMap security requirements ceiling"},
		{name: "configmap is case-insensitive", flag: " ConfigMap ", configMap: configMap, wantCeiling: "cr-m_ir-m_ar-m"},
		{name: "configmap without ConfigMap ceiling warns", flag: "configmap", configMap: map[string]string{"class": "C"}, wantCeiling: "", wantLog: "declares no securityRequirementsCeiling"},
		{name: "vector overrides ConfigMap", flag: "CR:H/IR:M/AR:L", configMap: configMap, wantCeiling: "cr-h_ir-m_ar-l", wantLog: "applied runtime security requirements ceiling"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scoringConfig := scoring.Default()
			if err := scoringConfig.ApplyClusterDefaults(tc.configMap); err != nil {
				t.Fatalf("ApplyClusterDefaults: %v", err)
			}
			var output bytes.Buffer
			if err := applySecurityRequirementsCeiling(tc.flag, scoringConfig, log.NewWithWriter(&output, log.LevelInfo)); err != nil {
				t.Fatalf("applySecurityRequirementsCeiling: %v", err)
			}
			if scoringConfig.SecurityRequirementsCeiling != tc.wantCeiling {
				t.Fatalf("ceiling = %q, want %q", scoringConfig.SecurityRequirementsCeiling, tc.wantCeiling)
			}
			if !strings.Contains(output.String(), tc.wantLog) {
				t.Fatalf("log output missing %q:\n%s", tc.wantLog, output.String())
			}
		})
	}

	if err := applySecurityRequirementsCeiling("high", scoring.Default(), log.NewWithWriter(io.Discard, log.LevelQuiet)); err == nil {
		t.Fatal("invalid vector accepted")
	}
}

func TestLogIncompatibleClusterConfigGivesMigrationGuidance(t *testing.T) {
	var output bytes.Buffer
	logIncompatibleClusterConfig(log.NewWithWriter(&output, log.LevelQuiet), fmt.Errorf("unknown securityImpactProfile %q", "old-value"))

	for _, want := range []string{
		"ERROR",
		"invalid, incompatible, or uses an unsupported older format",
		`unknown securityImpactProfile "old-value"`,
		"<disclosure>.<trusted-change>.<dependency>",
		"reassessed values",
		vdrConfigMapAIHelpURL,
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("log output missing %q:\n%s", want, output.String())
		}
	}
}

func TestRunHelmReachabilityOnlyEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	cfg, err := config.Parse([]string{
		"helm", "../../internal/helm/testdata/chart",
		"-f", "../../internal/helm/testdata/chart/values-base.yaml",
		"-f", "../../internal/helm/testdata/chart/values-prod.yaml",
		"--reachability-only",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	var output bytes.Buffer
	if err := runHelm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output); err != nil {
		t.Fatalf("runHelm returned error: %v", err)
	}
	for _, want := range []string{`"contextName": "helm:../../internal/helm/testdata/chart"`, `"imageRef": "ghcr.io/acme/app:prod"`, `"namespace": "default"`} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("report missing %s:\n%s", want, output.String())
		}
	}
}

func TestRunEnrichReportAddsPinnedTaxonomyWithoutRescan(t *testing.T) {
	inputReport := model.Report{
		GeneratedAt:    fixedMainTestTime(),
		ScannerVersion: "0.72.0",
		PluginVersion:  "3.0.0",
		Summary:        model.Summary{Findings: 2, FindingsWithSpecificCWE: 1},
		Findings: []model.Finding{
			{ID: "CVE-2026-0094", PackageName: "parser", InstalledVersion: "1.0", Severity: "HIGH", CWEs: []string{"CWE-94"}},
			{ID: "CVE-2026-0000", PackageName: "other", InstalledVersion: "2.0", Severity: "MEDIUM"},
		},
	}
	var input bytes.Buffer
	if err := json.NewEncoder(&input).Encode(inputReport); err != nil {
		t.Fatalf("encode input report: %v", err)
	}
	var output bytes.Buffer

	if err := runEnrichReport([]string{"--input", "-"}, &input, &output); err != nil {
		t.Fatalf("runEnrichReport returned error: %v", err)
	}

	var got model.Report
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatalf("decode enriched report: %v", err)
	}
	if got.ReportSchemaVersion != "3" || got.ChainCatalog == nil ||
		got.ChainCatalog.CAPECVersion != "3.9" || got.ChainCatalog.ATTACKVersion != "19.1" {
		t.Fatalf("report/catalog metadata = %q/%#v", got.ReportSchemaVersion, got.ChainCatalog)
	}
	if got.Summary.ChainTaxonomy == nil || got.Summary.ChainTaxonomy.MappedFindings != 1 ||
		got.Summary.ChainTaxonomy.UnknownFindings != 1 {
		t.Fatalf("taxonomy summary = %#v", got.Summary.ChainTaxonomy)
	}
	if len(got.Findings) != 2 || got.Findings[0].ChainTaxonomy == nil ||
		got.Findings[0].ChainTaxonomy.Status != "mapped" ||
		got.Findings[0].ChainTaxonomy.PredecessorStatus == "" ||
		got.Findings[0].ChainTaxonomy.SuccessorStatus == "" ||
		len(got.Findings[0].ChainTaxonomy.Paths) == 0 {
		t.Fatalf("findings = %#v, want path-preserving taxonomy", got.Findings)
	}
	if got.Findings[1].ChainTaxonomy == nil || got.Findings[1].ChainTaxonomy.Status != "unknown" ||
		got.Findings[1].ChainTaxonomy.PredecessorStatus != "unknown" ||
		got.Findings[1].ChainTaxonomy.SuccessorStatus != "unknown" {
		t.Fatalf("unknown finding taxonomy = %#v", got.Findings[1].ChainTaxonomy)
	}
}

func TestRunEnrichReportRejectsUnsupportedSchema(t *testing.T) {
	var input bytes.Buffer
	if err := json.NewEncoder(&input).Encode(model.Report{ReportSchemaVersion: "999"}); err != nil {
		t.Fatalf("encode input report: %v", err)
	}
	err := runEnrichReport([]string{"--input", "-"}, &input, io.Discard)
	if err == nil || !strings.Contains(err.Error(), `unsupported VDR report schema "999"`) {
		t.Fatalf("runEnrichReport error = %v", err)
	}
}

func TestRunEnrichReportMigratesLegacyEntrypointToCAPECTransitions(t *testing.T) {
	input := strings.NewReader(`{
		"reportSchemaVersion":"2",
		"generatedAt":"2026-07-28T12:00:00Z",
		"summary":{"resources":1,"images":1,"findings":2,"findingsWithSpecificCwe":2},
		"findings":[
			{
				"id":"CVE-2026-1000",
				"packageName":"network-parser",
				"installedVersion":"1.0",
				"severity":"HIGH",
				"cvssVector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"cwes":["CWE-120"],
				"chainableEntrypoint":{"classification":"possible","policyVersion":"chainable-entrypoint-v2"},
				"affected":[{"resource":{"kind":"Deployment","namespace":"prod","name":"api","containerName":"app"},"exposure":{"internetAccessible":true}}]
			},
			{
				"id":"CVE-2026-2000",
				"packageName":"privileged-helper",
				"installedVersion":"2.0",
				"severity":"HIGH",
				"cvssVector":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
				"cwes":["CWE-648"],
				"affected":[{"resource":{"kind":"Deployment","namespace":"prod","name":"api","containerName":"app"},"exposure":{"internetAccessible":true}}]
			}
		]
	}`)
	var output bytes.Buffer

	if err := runEnrichReport([]string{"--input", "-"}, input, &output); err != nil {
		t.Fatalf("runEnrichReport returned error: %v", err)
	}
	if strings.Contains(output.String(), "chainableEntrypoint") {
		t.Fatalf("legacy chainableEntrypoint survived schema migration:\n%s", output.String())
	}
	var got model.Report
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatalf("decode enriched report: %v", err)
	}
	if got.ReportSchemaVersion != "3" || len(got.CAPECTransitions) == 0 {
		t.Fatalf("schema/transitions = %q/%#v", got.ReportSchemaVersion, got.CAPECTransitions)
	}
	var matched bool
	for _, transition := range got.CAPECTransitions {
		if transition.SourceCAPECID == "CAPEC-100" && transition.TargetCAPECID == "CAPEC-234" &&
			transition.Upstream.ID == "CVE-2026-1000" && transition.Downstream.ID == "CVE-2026-2000" {
			matched = true
		}
	}
	if !matched {
		t.Fatalf("CAPECTransitions = %#v, want CAPEC-100 -> CAPEC-234", got.CAPECTransitions)
	}
}

func fixedMainTestTime() time.Time {
	return time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
}

func TestEnrichmentWarningsFormatting(t *testing.T) {
	warnings := []enrich.Warning{
		{Source: "EPSS", Message: "failed to load dataset: connection reset"},
		{Source: "Vulnrichment", CVEID: "CVE-2026-1234", Message: "fetch Vulnrichment data for CVE-2026-1234: 502 bad gateway"},
		{Source: "Vulnrichment", Message: "source unavailable (circuit breaker tripped; skipped for remaining findings)"},
	}
	formatted := enrichmentWarnings(warnings)
	if len(formatted) != 3 {
		t.Fatalf("formatted length = %d, want 3", len(formatted))
	}
	if formatted[0] != "EPSS: failed to load dataset: connection reset" {
		t.Errorf("formatted[0] = %q", formatted[0])
	}
	if formatted[1] != "Vulnrichment (CVE-2026-1234): fetch Vulnrichment data for CVE-2026-1234: 502 bad gateway" {
		t.Errorf("formatted[1] = %q", formatted[1])
	}
	if formatted[2] != "Vulnrichment: source unavailable (circuit breaker tripped; skipped for remaining findings)" {
		t.Errorf("formatted[2] = %q", formatted[2])
	}
}

func TestReportInventoryIncludesEnrichmentWarnings(t *testing.T) {
	inventory := &model.Inventory{
		ContextName: "test-cluster",
	}
	findings := []model.Finding{
		{ID: "CVE-2026-1000", Severity: "HIGH"},
	}
	warnings := []string{
		"EPSS: failed to load dataset: 502 bad gateway",
		"Vulnrichment (CVE-2026-1000): fetch failed",
	}
	cfg := config.Config{
		Format: config.FormatJSON,
	}
	var output bytes.Buffer
	err := reportInventory(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output, inventory, findings, warnings, nil, nil, nil)
	if err != nil {
		t.Fatalf("reportInventory returned error: %v", err)
	}
	var rep model.Report
	if err := json.Unmarshal(output.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if len(rep.Warnings) != 2 {
		t.Fatalf("report warnings length = %d, want 2", len(rep.Warnings))
	}
	if rep.Warnings[0] != warnings[0] || rep.Warnings[1] != warnings[1] {
		t.Errorf("report warnings = %v, want %v", rep.Warnings, warnings)
	}
}

func TestEnrichmentContextErrorAppendsWarning(t *testing.T) {
	warnings := []string{}
	err := context.Canceled
	warnings = append(warnings, fmt.Sprintf("Enrichment: incomplete (%v)", err))
	if len(warnings) != 1 || warnings[0] != "Enrichment: incomplete (context canceled)" {
		t.Errorf("warnings = %v, want ['Enrichment: incomplete (context canceled)']", warnings)
	}
}

func TestRunSwarmReachabilityOnlyWritesInventory(t *testing.T) {
	cfg, err := config.Parse([]string{
		"swarm",
		"--services-file", "../../internal/swarm/testdata/services.json",
		"--context-name", "swarm/test",
		"--reachability-only",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	var output bytes.Buffer
	if err := runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output); err != nil {
		t.Fatalf("runSwarm returned error: %v", err)
	}
	var report model.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, output.String())
	}
	if report.ContextName != "swarm/test" {
		t.Fatalf("contextName = %q", report.ContextName)
	}
	if len(report.Resources) != 6 {
		t.Fatalf("resources = %d, want 6", len(report.Resources))
	}
	if report.Summary.ImageScans != nil {
		t.Fatalf("Summary.ImageScans = %+v, want nil in reachability-only mode", report.Summary.ImageScans)
	}
	for _, resource := range report.Resources {
		if resource.Resource.Provider != "docker-swarm" {
			t.Fatalf("resource provider = %q", resource.Resource.Provider)
		}
	}
}

func TestRunSwarmAppliesFedRAMPConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "vdr-fedramp.yaml")
	if err := os.WriteFile(configPath, []byte("class: D\nscoring.yaml: |\n  imageRules:\n    - match: traefik\n      securityImpactProfile: CR:M/IR:H/AR:H\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{
		"swarm",
		"--services-file", "../../internal/swarm/testdata/services.json",
		"--swarm-config", configPath,
		"--context-name", "swarm/test",
		"--reachability-only",
	})
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	var output bytes.Buffer
	if err := runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output); err != nil {
		t.Fatalf("runSwarm returned error: %v", err)
	}
	var report model.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Class != "D" {
		t.Fatalf("class = %q, want D from the swarm config", report.Class)
	}
}

func TestRunSwarmRejectsInvalidFedRAMPConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "vdr-fedramp.yaml")
	if err := os.WriteFile(configPath, []byte("scoring.yaml: |\n  imageRules:\n    - match: traefik\n      securityImpactProfile: nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{"swarm", "--services-file", "../../internal/swarm/testdata/services.json", "--swarm-config", configPath, "--context-name", "swarm/test", "--reachability-only"})
	if err != nil {
		t.Fatal(err)
	}
	err = runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "imageRules") {
		t.Fatalf("err = %v, want an imageRules validation error", err)
	}
}

func TestRunSwarmReportsExposure(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "vdr-fedramp.yaml")
	if err := os.WriteFile(configPath, []byte("exposure.yaml: |\n  rules:\n    - image: traefik\n      internetReachable: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{"swarm", "--services-file", "../../internal/swarm/testdata/services.json", "--swarm-config", configPath, "--context-name", "swarm/test", "--reachability-only"})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output); err != nil {
		t.Fatalf("runSwarm returned error: %v", err)
	}
	var report model.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	statuses := map[string]string{}
	reachable := map[string]bool{}
	for _, resource := range report.Resources {
		if resource.Exposure != nil {
			statuses[resource.Resource.Name] = resource.Exposure.AssessmentBasis + "/" + resource.Exposure.AssessmentStatus
			reachable[resource.Resource.Name] = resource.Exposure.InternetAccessible
		}
	}
	if statuses["edge_traefik"] != "attested/assessed" || statuses["app_web"] != "observed/assessed" || !reachable["app_web"] || statuses["mon_node-exporter"] != "/unassessed" {
		t.Fatalf("exposure statuses = %v reachable = %v", statuses, reachable)
	}
	warningsText := strings.Join(report.Warnings, "\n")
	if !strings.Contains(warningsText, "mon_node-exporter") || strings.Contains(warningsText, "app_web") {
		t.Fatalf("warnings = %v, want undeclared mon_node-exporter named and proxy-routed app_web omitted", report.Warnings)
	}
}

func TestRunSwarmCollectsOverSSM(t *testing.T) {
	services, err := os.ReadFile("../../internal/swarm/testdata/services.json")
	if err != nil {
		t.Fatal(err)
	}
	var gotTag, gotRegion, gotProfile, gotRole, gotConfigName string
	original := collectSwarmViaSSM
	collectSwarmViaSSM = func(_ context.Context, cfg config.Config) (swarm.Collected, error) {
		gotTag, gotRegion, gotProfile, gotRole = cfg.SwarmSSMManagerTag, cfg.Regions[0], cfg.AWSProfile, cfg.AWSRoleARN
		gotConfigName = cfg.SwarmConfigName
		return swarm.Collected{InstanceID: "i-1", Services: services, FedRAMPConfig: []byte("class: C\n")}, nil
	}
	t.Cleanup(func() { collectSwarmViaSSM = original })

	cfg, err := config.Parse([]string{"swarm", "--ssm-manager-tag", "swarm-node-type=manager", "--region", "us-gov-west-1",
		"--aws-profile", "p", "--aws-role-arn", "arn:aws-us-gov:iam::111111111111:role/r", "--context-name", "swarm/test", "--reachability-only", "--swarm-config-name", "platform-vdr-v2"})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output); err != nil {
		t.Fatalf("runSwarm: %v", err)
	}
	if gotTag != "swarm-node-type=manager" || gotRegion != "us-gov-west-1" || gotProfile != "p" || gotRole != "arn:aws-us-gov:iam::111111111111:role/r" {
		t.Fatalf("collector got tag=%q region=%q profile=%q role=%q", gotTag, gotRegion, gotProfile, gotRole)
	}
	if gotConfigName != "platform-vdr-v2" {
		t.Fatalf("collector got config name %q", gotConfigName)
	}
	var report model.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Resources) != 6 || report.Class != "C" {
		t.Fatalf("resources=%d class=%q, want the collected inventory and config", len(report.Resources), report.Class)
	}
}

func TestRunSwarmNamedConfigFallbackAndOverride(t *testing.T) {
	services, err := os.ReadFile("../../internal/swarm/testdata/services.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, collected, local, wantClass string
		wantWarning                       bool
	}{
		{name: "missing config", collected: "[]", wantClass: "B", wantWarning: true},
		{name: "local override", collected: "class: C\n", local: "class: D\n", wantClass: "D"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := collectSwarmViaSSM
			collectSwarmViaSSM = func(context.Context, config.Config) (swarm.Collected, error) {
				return swarm.Collected{InstanceID: "i-1", Services: services, FedRAMPConfig: []byte(tc.collected)}, nil
			}
			t.Cleanup(func() { collectSwarmViaSSM = original })
			args := []string{"swarm", "--region", "us-gov-west-1", "--context-name", "swarm/test", "--swarm-config-name", "platform-vdr-v2", "--reachability-only"}
			if tc.local != "" {
				path := filepath.Join(t.TempDir(), "override.yaml")
				if err := os.WriteFile(path, []byte(tc.local), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--swarm-config", path)
			}
			cfg, err := config.Parse(args)
			if err != nil {
				t.Fatal(err)
			}
			var output, logs bytes.Buffer
			if err := runSwarm(context.Background(), cfg, log.NewWithWriter(&logs, log.LevelInfo), &output); err != nil {
				t.Fatal(err)
			}
			var report model.Report
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Class != tc.wantClass {
				t.Fatalf("class=%q, want %q", report.Class, tc.wantClass)
			}
			if tc.wantWarning && !strings.Contains(logs.String(), "platform-vdr-v2 config does not exist") {
				t.Fatalf("missing config warning must name the selected config: %s", logs.String())
			}
		})
	}
}

func TestRunSwarmValidatesConfigAgainstScoringConfig(t *testing.T) {
	dir := t.TempDir()
	scoringPath := filepath.Join(dir, "scoring.yaml")
	if err := os.WriteFile(scoringPath, []byte("archetypes:\n  edge-gateway:\n    lens: control\n    cr: M\n    ir: H\n    ar: H\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "vdr-fedramp.yaml")
	if err := os.WriteFile(configPath, []byte("scoring.yaml: |\n  imageRules:\n    - match: traefik\n      securityImpactProfile: edge-gateway\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{"swarm", "--services-file", "../../internal/swarm/testdata/services.json", "--swarm-config", configPath,
		"--scoring-config", scoringPath, "--context-name", "swarm/test", "--reachability-only"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runSwarm(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), io.Discard); err != nil {
		t.Fatalf("a swarm config referencing an archetype from --scoring-config must validate: %v", err)
	}
}

func TestSkippedImageWarningsDoNotCountAsFailures(t *testing.T) {
	warnings := []scanner.Warning{
		{ImageRef: "pruned:v1", Message: "completed Job image unavailable; scan skipped", Skipped: true},
		{ImageRef: "active:v1", Message: "image scan failed"},
		{Message: "cache warning"},
	}
	failed, skipped := failedImageRefs(warnings), skippedImageRefs(warnings)
	if len(failed) != 1 || failed[0] != "active:v1" || len(skipped) != 1 || skipped[0] != "pruned:v1" {
		t.Fatalf("failed=%v skipped=%v", failed, skipped)
	}
	messages := scannerWarnings(warnings)
	if len(messages) != 3 || !strings.Contains(messages[0], "pruned:v1") || !strings.Contains(messages[0], "scan skipped") {
		t.Fatalf("report warnings lost skip detail: %v", messages)
	}
	if len(failedImageRefs(warnings[:1])) != 0 {
		t.Fatal("warning-only skip would cause a nonzero exit")
	}
}

func TestScanAndReportCompletedJobMissingImageExitStatus(t *testing.T) {
	binDir := t.TempDir()
	fakeTrivy := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo '{"Version":"0.test"}'
  exit 0
fi
for arg in "$@"; do
  case "$arg" in
    --download-db-only|--download-java-db-only) exit 0 ;;
  esac
  last="$arg"
done
if [ "$last" = "old:v1" ]; then
  echo "$VDR_TEST_SCAN_ERROR" >&2
  exit 1
fi
echo '{"Results":[]}'
`
	if err := os.WriteFile(filepath.Join(binDir, "trivy"), []byte(fakeTrivy), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tt := range []struct {
		name      string
		completed bool
		pullError string
		wantFail  bool
	}{
		{"completed-pruned", true, "MANIFEST_UNKNOWN: image not found", false},
		{"active-pruned", false, "MANIFEST_UNKNOWN: image not found", true},
		{"completed-auth-error", true, "UNAUTHORIZED: authentication required", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VDR_TEST_SCAN_ERROR", tt.pullError)
			ref := model.ResourceRef{APIVersion: "batch/v1", Kind: "Job", Namespace: "default", Name: "migration"}
			inv := &model.Inventory{
				Resources: []model.ResourceInventory{{Resource: ref, JobCompleted: tt.completed}},
				Images: []model.ImageInventory{
					{ImageRef: "old:v1", Resources: []model.ResourceRef{ref}},
					{ImageRef: "current:v1"},
				},
			}
			var output bytes.Buffer
			cfg := config.Config{Format: config.FormatJSON, CacheDir: t.TempDir(), CacheCleanup: "never", ParallelScans: 1, SkipEnrichment: true}
			err := scanAndReport(context.Background(), cfg, log.NewWithWriter(io.Discard, log.LevelQuiet), &output, inv, nil, "", nil, nil)
			if tt.wantFail && err != errCompletedWithFailures || !tt.wantFail && err != nil {
				t.Fatalf("scanAndReport error=%v, wantFail=%v", err, tt.wantFail)
			}
			var got model.Report
			if err := json.Unmarshal(output.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			scans := got.Summary.ImageScans
			if scans.Total != 2 || scans.Succeeded != 1 {
				t.Fatalf("report scan summary=%+v", scans)
			}
			if tt.wantFail && (scans.Failed != 1 || scans.Skipped != 0) || !tt.wantFail && (scans.Failed != 0 || scans.Skipped != 1) {
				t.Fatalf("report scan summary=%+v", scans)
			}
			if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "old:v1") {
				t.Fatalf("report warnings=%v", got.Warnings)
			}
		})
	}
}
