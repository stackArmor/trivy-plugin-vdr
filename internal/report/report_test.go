package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/chaincatalog"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scoring"
)

func TestBuildFindingViewKeepsAffectedResourcesAndSummary(t *testing.T) {
	inv := sampleInventory()
	findings := []model.Finding{sampleFinding("CVE-2026-0001", "HIGH", 0.7)}
	exposures := map[model.ResourceRef]model.Exposure{sampleContainerRef(): {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"}}

	got := Build(inv, findings, exposures, Options{GeneratedAt: fixedTime(), View: ViewFindings})

	if got.Summary.Resources != 1 || got.Summary.Images != 1 || got.Summary.Findings != 1 || got.Summary.BySeverity["HIGH"] != 1 {
		t.Fatalf("Summary = %#v, want one resource/image/high finding", got.Summary)
	}
	if got.Summary.InternetAccessible != 1 {
		t.Fatalf("InternetAccessible summary = %d, want 1", got.Summary.InternetAccessible)
	}
	if len(got.Findings) != 1 || len(got.Findings[0].AffectedResources) != 1 {
		t.Fatalf("Findings = %#v, want finding with affected resource", got.Findings)
	}
	if len(got.Resources) != 0 {
		t.Fatalf("Resources len = %d, want 0 for finding view", len(got.Resources))
	}
}

func TestBuildAndRenderJSONIncludeVersionMetadata(t *testing.T) {
	got := Build(nil, nil, nil, Options{
		GeneratedAt:    fixedTime(),
		ScannerVersion: "0.72.0",
		PluginVersion:  "2.3.1",
	})

	if got.ScannerVersion != "0.72.0" || got.PluginVersion != "2.3.1" {
		t.Fatalf("versions = scanner %q, plugin %q", got.ScannerVersion, got.PluginVersion)
	}
	if got.ReportSchemaVersion != ReportSchemaVersion {
		t.Fatalf("ReportSchemaVersion = %q, want %q", got.ReportSchemaVersion, ReportSchemaVersion)
	}
	var output bytes.Buffer
	if err := RenderJSON(&output, got); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatalf("decode rendered JSON: %v", err)
	}
	if decoded["reportSchemaVersion"] != ReportSchemaVersion || decoded["scannerVersion"] != "0.72.0" || decoded["pluginVersion"] != "2.3.1" {
		t.Fatalf("rendered version metadata = %#v", decoded)
	}
}

func TestBuildCarriesCloudScopeToReportAndResources(t *testing.T) {
	inv := sampleInventory()
	inv.Cloud = model.NewCloudContext("gcp", "my-proj", []string{"us-east4"})
	findings := []model.Finding{sampleFinding("CVE-2026-0001", "HIGH", 0.7)}
	wantCloud := inv.Cloud
	wantResourceCloud := &model.ResourceCloud{CloudAccount: inv.Cloud.CloudAccount, Region: "us-east4"}

	resources := Build(inv, findings, nil, Options{GeneratedAt: fixedTime(), View: ViewResources})
	if !reflect.DeepEqual(resources.Cloud, wantCloud) {
		t.Fatalf("resources view Cloud = %#v, want %#v", resources.Cloud, wantCloud)
	}
	if len(resources.Resources) != 1 || !reflect.DeepEqual(resources.Resources[0].Cloud, wantResourceCloud) {
		t.Fatalf("resources[0].Cloud = %#v, want %#v", resources.Resources, wantResourceCloud)
	}

	findingsView := Build(inv, findings, nil, Options{GeneratedAt: fixedTime(), View: ViewFindings})
	if !reflect.DeepEqual(findingsView.Cloud, wantCloud) {
		t.Fatalf("findings view Cloud = %#v, want %#v", findingsView.Cloud, wantCloud)
	}
	if len(findingsView.Assets) != 1 || !reflect.DeepEqual(findingsView.Assets[0].Cloud, wantResourceCloud) {
		t.Fatalf("assets[0].Cloud = %#v, want %#v", findingsView.Assets, wantResourceCloud)
	}

	var output bytes.Buffer
	if err := RenderJSON(&output, resources); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	var decoded struct {
		Cloud     map[string]any   `json:"cloud"`
		Resources []map[string]any `json:"resources"`
	}
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatalf("decode rendered JSON: %v", err)
	}
	if decoded.Cloud["provider"] != "gcp" || decoded.Cloud["accountId"] != "my-proj" || decoded.Cloud["accountType"] != "project" {
		t.Fatalf("rendered cloud = %#v", decoded.Cloud)
	}
	if got, _ := decoded.Resources[0]["cloud"].(map[string]any); got["region"] != "us-east4" {
		t.Fatalf("rendered resources[0].cloud = %#v", decoded.Resources[0]["cloud"])
	}
}

func TestBuildCarriesClusterName(t *testing.T) {
	inv := sampleInventory()
	inv.ClusterName = "prod"
	for _, view := range []string{ViewFindings, ViewResources} {
		var output bytes.Buffer
		if err := RenderJSON(&output, Build(inv, nil, nil, Options{GeneratedAt: fixedTime(), View: view})); err != nil {
			t.Fatalf("RenderJSON returned error: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
			t.Fatalf("decode rendered JSON: %v", err)
		}
		if decoded["clusterName"] != "prod" {
			t.Fatalf("%s view clusterName = %#v, want prod", view, decoded["clusterName"])
		}
	}

	var output bytes.Buffer
	if err := RenderJSON(&output, Build(sampleInventory(), nil, nil, Options{GeneratedAt: fixedTime()})); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	if bytes.Contains(output.Bytes(), []byte(`"clusterName"`)) {
		t.Fatalf("clusterName rendered without a known cluster name")
	}
}

func TestBuildOmitsCloudWithoutScope(t *testing.T) {
	if got := Build(sampleInventory(), nil, nil, Options{GeneratedAt: fixedTime()}); got.Cloud != nil {
		t.Fatalf("Cloud = %#v, want nil when the inventory has no cloud scope", got.Cloud)
	}
}

func TestBuildIncludesPathPreservingChainTaxonomyAndCoverage(t *testing.T) {
	mapped := sampleFinding("CVE-2026-0094", "HIGH", 0.7)
	mapped.CWEs = []string{"CWE-94"}
	unknown := sampleFinding("CVE-2026-0000", "MEDIUM", 0.2)

	got := Build(sampleInventory(), []model.Finding{mapped, unknown}, nil, Options{
		GeneratedAt:          fixedTime(),
		View:                 ViewFindings,
		IncludeChainTaxonomy: true,
	})

	if got.ChainCatalog == nil || got.ChainCatalog.CAPECVersion != "3.9" || got.ChainCatalog.ATTACKVersion != "19.1" {
		t.Fatalf("ChainCatalog = %#v, want pinned CAPEC/ATT&CK metadata", got.ChainCatalog)
	}
	if got.Summary.ChainTaxonomy == nil {
		t.Fatal("Summary.ChainTaxonomy = nil")
	}
	if got.Summary.ChainTaxonomy.MappedFindings != 1 || got.Summary.ChainTaxonomy.UnknownFindings != 1 ||
		got.Summary.ChainTaxonomy.FindingsWithATTACKTechnique != 1 {
		t.Fatalf("ChainTaxonomy summary = %#v", got.Summary.ChainTaxonomy)
	}

	var evidence *model.ChainTaxonomyEvidence
	for i := range got.Findings {
		if got.Findings[i].ID == mapped.ID {
			evidence = got.Findings[i].ChainTaxonomy
		}
	}
	if evidence == nil || evidence.Status != "mapped" || evidence.PredecessorStatus == "" ||
		evidence.SuccessorStatus == "" || len(evidence.Paths) != 2 {
		t.Fatalf("mapped ChainTaxonomy = %#v, want two CWE-94 CAPEC paths", evidence)
	}
	for _, path := range evidence.Paths {
		if path.CWEID != "CWE-94" || path.CAPECID == "" || path.CAPECName == "" {
			t.Fatalf("path = %#v, want preserved CWE-94 -> CAPEC evidence", path)
		}
	}

	var output bytes.Buffer
	if err := RenderJSON(&output, got); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	for _, want := range []string{
		`"reportSchemaVersion": "3"`,
		`"chainCatalog"`,
		`"chainTaxonomy"`,
		`"taxonomyRole"`,
		`"predecessorStatus"`,
		`"successorStatus"`,
		`"CAPEC-35"`,
		`"attackTechniqueIds"`,
		`"chain-taxonomy-v1"`,
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("rendered JSON missing %q:\n%s", want, output.String())
		}
	}
}

func TestBuildOmitsChainTaxonomyByDefault(t *testing.T) {
	finding := sampleFinding("CVE-2026-0094", "HIGH", 0.7)
	finding.CWEs = []string{"CWE-94"}
	finding.ChainTaxonomy = &model.ChainTaxonomyEvidence{Status: "mapped"}

	got := Build(sampleInventory(), []model.Finding{finding}, nil, Options{
		GeneratedAt: fixedTime(),
		View:        ViewFindings,
	})

	if got.ChainCatalog != nil || got.Summary.ChainTaxonomy != nil || len(got.CAPECTransitions) != 0 {
		t.Fatalf("catalog/summary/transitions = %#v/%#v/%#v, want taxonomy omitted by default", got.ChainCatalog, got.Summary.ChainTaxonomy, got.CAPECTransitions)
	}
	if len(got.Findings) != 1 || got.Findings[0].ChainTaxonomy != nil {
		t.Fatalf("Findings = %#v, want taxonomy omitted by default", got.Findings)
	}
}

func TestBuildSuppressEnrichmentsOmitsChainTaxonomy(t *testing.T) {
	finding := sampleFinding("CVE-2026-0094", "HIGH", 0.7)
	finding.CWEs = []string{"CWE-94"}

	got := Build(sampleInventory(), []model.Finding{finding}, nil, Options{
		GeneratedAt:          fixedTime(),
		View:                 ViewFindings,
		SuppressEnrichments:  true,
		IncludeChainTaxonomy: true,
	})

	if got.ChainCatalog != nil || got.Summary.ChainTaxonomy != nil {
		t.Fatalf("catalog/summary = %#v/%#v, want taxonomy omitted", got.ChainCatalog, got.Summary.ChainTaxonomy)
	}
	if len(got.Findings) != 1 || got.Findings[0].ChainTaxonomy != nil {
		t.Fatalf("Findings = %#v, want taxonomy omitted", got.Findings)
	}
}

func TestBuildIncludesExactSameResourceCAPECTransitions(t *testing.T) {
	upstream := sampleFinding("CVE-2026-1000", "HIGH", 0.7)
	upstream.PackageName = "network-parser"
	upstream.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	upstream.CWEs = []string{"CWE-120"}
	downstream := sampleFinding("CVE-2026-2000", "HIGH", 0.4)
	downstream.PackageName = "privileged-helper"
	downstream.CVSSVector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	downstream.CWEs = []string{"CWE-648"}

	exposures := map[model.ResourceRef]model.Exposure{
		sampleContainerRef(): {InternetAccessible: true},
	}
	got := Build(sampleInventory(), []model.Finding{upstream, downstream}, exposures, Options{
		GeneratedAt: fixedTime(), View: ViewFindings, IncludeChainTaxonomy: true,
	})
	emptyCatalog, err := chaincatalog.Parse([]byte(`{"schemaVersion":"1","patterns":{},"cwes":{}}`))
	if err != nil {
		t.Fatalf("parse empty comparison catalog: %v", err)
	}
	baseline := Build(sampleInventory(), []model.Finding{upstream, downstream}, exposures, Options{
		GeneratedAt: fixedTime(), View: ViewFindings, IncludeChainTaxonomy: true, ChainCatalog: emptyCatalog,
	})

	var matched *model.CAPECTransitionCandidate
	for i := range got.CAPECTransitions {
		transition := &got.CAPECTransitions[i]
		if transition.SourceCAPECID == "CAPEC-100" && transition.TargetCAPECID == "CAPEC-234" {
			matched = transition
			break
		}
	}
	if matched == nil || matched.Upstream.ID != upstream.ID || matched.Downstream.ID != downstream.ID ||
		matched.CandidateClass != "external_to_follow_on" ||
		matched.Upstream.Role != "candidate_entrypoint" || matched.Downstream.Role != "candidate_follower" ||
		matched.Upstream.AttackVector != "N" || matched.Upstream.PrivilegesRequired != "N" ||
		matched.Downstream.AttackVector != "L" {
		t.Fatalf("CAPECTransitions = %#v, want explicit CAPEC-100 -> CAPEC-234 pair", got.CAPECTransitions)
	}
	if got.Summary.ChainTaxonomy == nil ||
		got.Summary.ChainTaxonomy.TransitionCandidates != len(got.CAPECTransitions) ||
		got.Summary.ChainTaxonomy.EntrypointCandidates != 1 ||
		got.Summary.ChainTaxonomy.UniqueEntrypointCVEs != 1 ||
		got.Summary.ChainTaxonomy.ResourcesWithTransitions != 1 {
		t.Fatalf("transition summary = %#v", got.Summary.ChainTaxonomy)
	}
	if !reflect.DeepEqual(got.Findings[1].Remediation, baseline.Findings[1].Remediation) {
		t.Fatalf("downstream remediation changed by CAPEC evidence: got %#v, baseline %#v", got.Findings[1].Remediation, baseline.Findings[1].Remediation)
	}

	var output bytes.Buffer
	if err := RenderJSON(&output, got); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	for _, want := range []string{`"capecTransitions"`, `"role": "candidate_entrypoint"`, `"role": "candidate_follower"`, `"relationship": "CanPrecede"`, `"evidenceLevel": "pattern_level_candidate"`, `"policyVersion": "capec-transition-v1"`} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("rendered JSON missing %q:\n%s", want, output.String())
		}
	}
	if strings.Contains(output.String(), "chainableEntrypoint") {
		t.Fatalf("retired chainableEntrypoint field is still present:\n%s", output.String())
	}
}

func TestBuildFindingViewIncludesPerAffectedResourceExposure(t *testing.T) {
	inv := sampleInventory()
	exposed := sampleContainerRef()
	internal := model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "internal", ContainerName: "app", ContainerType: "container"}
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.AffectedResources = []model.ResourceRef{exposed, internal}
	finding.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
	finding.CWEs = []string{"CWE-94"}
	exposures := map[model.ResourceRef]model.Exposure{
		exposed: {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"},
	}

	got := Build(inv, []model.Finding{finding}, exposures, Options{GeneratedAt: fixedTime(), View: ViewFindings})

	if len(got.Findings) != 1 || len(got.Findings[0].Affected) != 2 {
		t.Fatalf("Affected = %#v, want per-resource details for both affected resources", got.Findings)
	}
	for _, affected := range got.Findings[0].Affected {
		if affected.Resource == exposed && (affected.Exposure == nil || !affected.Exposure.InternetAccessible) {
			t.Fatalf("Affected exposed entry = %#v, want internet exposure", affected)
		}
		if affected.Resource == internal && affected.Exposure != nil {
			t.Fatalf("Affected internal entry = %#v, want no exposure", affected)
		}
	}
}

func TestBuildFindingViewPublishesPerAssetFacts(t *testing.T) {
	inv := sampleInventory()
	exposed := sampleContainerRef()
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.AffectedResources = []model.ResourceRef{exposed}
	exposures := map[model.ResourceRef]model.Exposure{
		exposed: {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"},
	}

	got := Build(inv, []model.Finding{finding}, exposures, Options{GeneratedAt: fixedTime(), View: ViewFindings})

	if len(got.Assets) != 1 {
		t.Fatalf("Assets len = %d, want 1: %#v", len(got.Assets), got.Assets)
	}
	asset := got.Assets[0]
	if asset.Resource != exposed {
		t.Fatalf("Assets[0].Resource = %#v, want %#v", asset.Resource, exposed)
	}
	if asset.Exposure == nil || !asset.Exposure.InternetAccessible {
		t.Fatalf("Assets[0].Exposure = %#v, want the asset's own internet exposure", asset.Exposure)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("Findings len = %d, want the findings view intact", len(got.Findings))
	}
	// Resources must stay empty so the CycloneDX writer keeps taking its
	// findings-view fallback instead of reading vulnerabilities from per-resource
	// findings that this projection deliberately drops.
	if len(got.Resources) != 0 {
		t.Fatalf("Resources = %#v, want empty in the findings view", got.Resources)
	}
}

func TestBuildResourceViewIncludesSecurityAndExposure(t *testing.T) {
	inv := sampleInventory()
	findings := []model.Finding{sampleFinding("CVE-2026-0001", "HIGH", 0.7)}
	exposures := map[model.ResourceRef]model.Exposure{sampleContainerRef(): {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"}}

	got := Build(inv, findings, exposures, Options{GeneratedAt: fixedTime(), View: ViewResources})

	if len(got.Resources) != 1 {
		t.Fatalf("Resources len = %d, want 1: %#v", len(got.Resources), got.Resources)
	}
	resource := got.Resources[0]
	if resource.Resource.ContainerName != "app" {
		t.Fatalf("Resource = %#v, want app container ref", resource.Resource)
	}
	if resource.Exposure == nil || !resource.Exposure.InternetAccessible {
		t.Fatalf("Exposure = %#v, want internet accessible", resource.Exposure)
	}
	if len(resource.Images) != 1 || resource.Images[0].Security == nil || resource.Images[0].Security.Privileged == nil || !*resource.Images[0].Security.Privileged {
		t.Fatalf("Images = %#v, want container security metadata", resource.Images)
	}
	if len(resource.Findings) != 1 || resource.Findings[0].Exposure == nil || !resource.Findings[0].Exposure.InternetAccessible {
		t.Fatalf("Findings = %#v, want finding scoped to exposed resource", resource.Findings)
	}
}

func TestBuildResourcesViewPreservesCloudRunIdentity(t *testing.T) {
	ref := model.ResourceRef{
		APIVersion:    "run.googleapis.com/v1",
		Kind:          "Service",
		Provider:      "gcp-cloud-run",
		Project:       "armory-gss-prod",
		Region:        "us-east4",
		Name:          "peregrine",
		ContainerName: "gateway",
		ContainerType: "container",
	}
	inventory := &model.Inventory{
		ContextName: "cloudrun/armory-gss-prod",
		Resources: []model.ResourceInventory{{
			Resource: model.ResourceRef{
				APIVersion: "run.googleapis.com/v1",
				Kind:       "Service",
				Provider:   "gcp-cloud-run",
				Project:    "armory-gss-prod",
				Region:     "us-east4",
				Name:       "peregrine",
			},
			Images: []model.ContainerImage{{
				Name:          "gateway",
				ContainerType: "container",
				ImageRef:      "us-east4-docker.pkg.dev/armory-gss-prod/peregrine/peregrine:1",
			}},
		}},
		Images: []model.ImageInventory{{
			ImageRef:  "us-east4-docker.pkg.dev/armory-gss-prod/peregrine/peregrine:1",
			Resources: []model.ResourceRef{ref},
		}},
	}

	got := Build(inventory, nil, nil, Options{GeneratedAt: fixedTime(), View: ViewResources})
	if len(got.Resources) != 1 {
		t.Fatalf("resources = %d, want 1", len(got.Resources))
	}
	if got.Resources[0].Resource.Project != "armory-gss-prod" || got.Resources[0].Resource.Region != "us-east4" {
		t.Fatalf("resource identity = %#v, want project and region preserved", got.Resources[0].Resource)
	}
}

func TestBuildResourcesViewPreservesRuntimeAndProviderMetadata(t *testing.T) {
	ref := model.ResourceRef{
		APIVersion: "ecs.amazonaws.com/v1",
		Kind:       "TaskDefinition",
		Provider:   "aws-ecs",
		Region:     "us-east-1",
		Name:       "api:7",
	}
	inventory := &model.Inventory{
		ContextName: "ecs",
		Resources: []model.ResourceInventory{{
			Resource: ref,
			ProviderMetadata: map[string]string{
				"ecs.networkMode": "awsvpc",
			},
			Runtime: &model.RuntimeMetadata{
				Status:   "defined_only",
				Evidence: []string{"task definition api:7 is defined_only"},
			},
			Images: []model.ContainerImage{{
				Name:          "api",
				ContainerType: "container",
				ImageRef:      "example.com/api:1",
			}},
		}},
	}

	got := Build(inventory, nil, nil, Options{GeneratedAt: fixedTime(), View: ViewResources})

	if len(got.Resources) != 1 {
		t.Fatalf("resources = %d, want 1", len(got.Resources))
	}
	if got.Resources[0].Runtime == nil || got.Resources[0].Runtime.Status != "defined_only" {
		t.Fatalf("Runtime = %#v", got.Resources[0].Runtime)
	}
	if got.Resources[0].ProviderMetadata["ecs.networkMode"] != "awsvpc" {
		t.Fatalf("ProviderMetadata = %#v", got.Resources[0].ProviderMetadata)
	}
}

func TestBuildResourceViewIncludesCleanInventoryResources(t *testing.T) {
	inv := sampleInventory()
	inv.Resources = append(inv.Resources, model.ResourceInventory{
		Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "clean"},
		Images: []model.ContainerImage{{
			Name:          "app",
			ContainerType: "container",
			ImageRef:      "example/clean:v1",
		}},
	})
	exposures := map[model.ResourceRef]model.Exposure{
		{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "clean", ContainerName: "app", ContainerType: "container"}: {
			InternetAccessible: true,
			Provider:           "gke",
			RouteKind:          "Ingress",
			RouteName:          "clean",
		},
	}

	got := Build(inv, nil, exposures, Options{GeneratedAt: fixedTime(), View: ViewResources})

	if len(got.Resources) != 2 {
		t.Fatalf("Resources len = %d, want all 2 inventory containers: %#v", len(got.Resources), got.Resources)
	}
	var clean *model.ResourceReport
	for i := range got.Resources {
		if got.Resources[i].Resource.Name == "clean" {
			clean = &got.Resources[i]
		}
	}
	if clean == nil {
		t.Fatalf("Resources = %#v, want clean resource without findings", got.Resources)
	}
	if len(clean.Findings) != 0 {
		t.Fatalf("clean Findings = %#v, want none", clean.Findings)
	}
	if clean.Exposure == nil || !clean.Exposure.InternetAccessible {
		t.Fatalf("clean Exposure = %#v, want internet accessible", clean.Exposure)
	}
	if got.Summary.InternetAccessible != 1 {
		t.Fatalf("InternetAccessible summary = %d, want 1 from full inventory exposure", got.Summary.InternetAccessible)
	}
}

func TestBuildScanReachabilityReportSuppressesScoringAndEnrichmentButKeepsExposureAndClassification(t *testing.T) {
	inv := sampleInventory()
	inv.Resources[0].Labels = map[string]string{"vdr.fedramp.io/security-impact-profile": "dev-test"}
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.Suppressed = true
	finding.Suppression = &model.Suppression{Source: "vex", Status: "affected"}
	exposures := map[model.ResourceRef]model.Exposure{
		sampleContainerRef(): {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"},
	}

	got := Build(inv, []model.Finding{finding}, exposures, Options{
		GeneratedAt:         fixedTime(),
		View:                ViewFindings,
		ClassificationOnly:  true,
		SuppressEnrichments: true,
	})

	if len(got.SuppressedFindings) != 1 {
		t.Fatalf("SuppressedFindings = %#v, want one suppressed finding", got.SuppressedFindings)
	}
	suppressed := got.SuppressedFindings[0]
	if suppressed.EPSS != nil || suppressed.Vulnrichment != nil {
		t.Fatalf("enrichment fields = %#v/%#v, want nil", suppressed.EPSS, suppressed.Vulnrichment)
	}
	if suppressed.Pain != nil || suppressed.Remediation != nil || suppressed.WouldHaveBeenPain != nil || suppressed.WouldHaveBeenRemediation != nil {
		t.Fatalf("scoring fields leaked in suppressed finding: %#v", suppressed)
	}
	if suppressed.Exposure == nil || !suppressed.Exposure.InternetAccessible {
		t.Fatalf("Exposure = %#v, want internet-reachable exposure", suppressed.Exposure)
	}
	if len(suppressed.Affected) != 1 {
		t.Fatalf("Affected = %#v, want one affected resource", suppressed.Affected)
	}
	affected := suppressed.Affected[0]
	if affected.Pain != nil || affected.Remediation != nil {
		t.Fatalf("affected scoring fields = %#v/%#v, want nil", affected.Pain, affected.Remediation)
	}
	if affected.Exposure == nil || !affected.Exposure.InternetAccessible {
		t.Fatalf("affected Exposure = %#v, want internet-reachable exposure", affected.Exposure)
	}
	if affected.Classification == nil {
		t.Fatalf("Classification missing from affected resource: %#v", affected)
	}
	if affected.Classification.Class != "B" || affected.Classification.SecurityImpactProfile != "dev-test" || affected.Classification.SecurityImpactProfileSource != "label" {
		t.Fatalf("Classification = %#v, want class B dev-test from label", affected.Classification)
	}

	var buf bytes.Buffer
	if err := RenderJSON(&buf, got); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}
	output := buf.String()
	for _, want := range []string{`"exposure"`, `"internetAccessible"`, `"classification"`, `"class"`, `"securityImpactProfile"`} {
		if !strings.Contains(output, want) {
			t.Fatalf("JSON output missing %s:\n%s", want, output)
		}
	}
	for _, forbidden := range []string{`"epss"`, `"vulnrichment"`, `"pain"`, `"remediation"`, `"wouldHaveBeenPain"`, `"wouldHaveBeenRemediation"`} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("JSON output leaked %s:\n%s", forbidden, output)
		}
	}
}

func TestBuildFiltersBySeverityAndEPSS(t *testing.T) {
	inv := sampleInventory()
	findings := []model.Finding{
		sampleFinding("CVE-2026-0001", "MEDIUM", 0.9),
		sampleFinding("CVE-2026-0002", "CRITICAL", 0.2),
		sampleFinding("CVE-2026-0003", "HIGH", 0.8),
	}

	got := Build(inv, findings, nil, Options{GeneratedAt: fixedTime(), View: ViewFindings, MinSeverity: "HIGH", MinEPSS: 0.5})

	if len(got.Findings) != 1 || got.Findings[0].ID != "CVE-2026-0003" {
		t.Fatalf("Findings = %#v, want only high EPSS high-severity finding", got.Findings)
	}
	if got.Summary.Findings != 1 || got.Summary.BySeverity["HIGH"] != 1 {
		t.Fatalf("Summary = %#v, want one HIGH finding", got.Summary)
	}
}

func TestBuildSeparatesSuppressedFindingsWithWouldHaveBeenPain(t *testing.T) {
	inv := sampleInventory()
	active := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	suppressed := sampleFinding("CVE-2026-0002", "HIGH", 0.7)
	suppressed.Suppressed = true
	suppressed.Suppression = &model.Suppression{
		Source:          "vex",
		Status:          "not_affected",
		Justification:   "vulnerable_code_not_in_execute_path",
		StatementSource: "VEX document",
	}
	exposures := map[model.ResourceRef]model.Exposure{sampleContainerRef(): {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"}}

	got := Build(inv, []model.Finding{active, suppressed}, exposures, Options{GeneratedAt: fixedTime(), View: ViewFindings})

	if got.Summary.Findings != 1 {
		t.Fatalf("Summary.Findings = %d, want only active findings counted", got.Summary.Findings)
	}
	if len(got.Findings) != 1 || got.Findings[0].ID != "CVE-2026-0001" {
		t.Fatalf("Findings = %#v, want only active finding", got.Findings)
	}
	if len(got.SuppressedFindings) != 1 {
		t.Fatalf("SuppressedFindings = %#v, want one suppressed finding", got.SuppressedFindings)
	}
	gotSuppressed := got.SuppressedFindings[0]
	if gotSuppressed.ID != "CVE-2026-0002" || !gotSuppressed.Suppressed || gotSuppressed.Suppression == nil {
		t.Fatalf("suppressed finding = %#v, want VEX-dispositioned finding", gotSuppressed)
	}
	if gotSuppressed.Pain != nil || gotSuppressed.Remediation != nil {
		t.Fatalf("active Pain/Remediation = %#v/%#v, want nil for suppressed finding", gotSuppressed.Pain, gotSuppressed.Remediation)
	}
	if gotSuppressed.WouldHaveBeenPain == nil || gotSuppressed.WouldHaveBeenRemediation == nil {
		t.Fatalf("would-have-been Pain/Remediation missing: %#v", gotSuppressed)
	}
	if gotSuppressed.WouldHaveBeenPain.Tier == "" || gotSuppressed.WouldHaveBeenRemediation.Deadline == "" {
		t.Fatalf("would-have-been values incomplete: %#v/%#v", gotSuppressed.WouldHaveBeenPain, gotSuppressed.WouldHaveBeenRemediation)
	}
}

func sampleOCIVEX() *model.VEXAnalysis {
	return &model.VEXAnalysis{
		Source:            "oci-cyclonedx-vex",
		Format:            "cyclonedx",
		State:             "not_affected",
		Justification:     "code_not_reachable",
		Detail:            "Ingress TLS terminates at Envoy; the backend never registers a gRPC server.",
		Responses:         []string{"will_not_fix"},
		StatementSource:   "oci://registry.example.com/web@sha256:1111",
		AttestationDigest: "sha256:2222",
	}
}

func TestBuildKeepsOCIVEXAnnotatedFindingsActiveWithPain(t *testing.T) {
	inv := sampleInventory()
	annotated := sampleFinding("CVE-2026-33186", "HIGH", 0.7)
	annotated.VEX = sampleOCIVEX()
	exposures := map[model.ResourceRef]model.Exposure{sampleContainerRef(): {InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"}}

	for _, view := range []string{ViewFindings, ViewResources} {
		t.Run(view, func(t *testing.T) {
			got := Build(inv, []model.Finding{annotated}, exposures, Options{GeneratedAt: fixedTime(), View: view, Dedupe: true})
			if len(got.SuppressedFindings) != 0 {
				t.Fatalf("SuppressedFindings = %#v, want OCI VEX findings to stay active", got.SuppressedFindings)
			}
			if got.Summary.Findings != 1 {
				t.Fatalf("Summary.Findings = %d, want the VEX-annotated finding counted", got.Summary.Findings)
			}
			findings := got.Findings
			if view == ViewResources {
				if len(got.Resources) != 1 {
					t.Fatalf("Resources = %#v, want one resource", got.Resources)
				}
				findings = got.Resources[0].Findings
			}
			if len(findings) != 1 {
				t.Fatalf("findings = %#v, want one finding", findings)
			}
			finding := findings[0]
			if finding.Suppressed || finding.Suppression != nil || finding.WouldHaveBeenPain != nil {
				t.Fatalf("finding = %#v, want no suppression for OCI VEX", finding)
			}
			if !reflect.DeepEqual(finding.VEX, sampleOCIVEX()) {
				t.Fatalf("VEX = %#v, want %#v", finding.VEX, sampleOCIVEX())
			}
			if finding.Pain == nil || finding.Remediation == nil {
				t.Fatalf("Pain/Remediation = %#v/%#v, want scored values", finding.Pain, finding.Remediation)
			}
			if len(finding.Affected) != 1 || finding.Affected[0].Pain == nil || finding.Affected[0].Remediation == nil {
				t.Fatalf("Affected = %#v, want per-asset pain and remediation intact", finding.Affected)
			}

			var buf bytes.Buffer
			if err := RenderJSON(&buf, got); err != nil {
				t.Fatalf("RenderJSON returned error: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
				t.Fatal(err)
			}
			var raw map[string]any
			if view == ViewResources {
				raw = decoded["resources"].([]any)[0].(map[string]any)["findings"].([]any)[0].(map[string]any)
			} else {
				raw = decoded["findings"].([]any)[0].(map[string]any)
			}
			wantVEX := map[string]any{
				"source":            "oci-cyclonedx-vex",
				"format":            "cyclonedx",
				"state":             "not_affected",
				"justification":     "code_not_reachable",
				"detail":            "Ingress TLS terminates at Envoy; the backend never registers a gRPC server.",
				"responses":         []any{"will_not_fix"},
				"statementSource":   "oci://registry.example.com/web@sha256:1111",
				"attestationDigest": "sha256:2222",
			}
			if !reflect.DeepEqual(raw["vex"], wantVEX) {
				t.Fatalf("JSON vex = %#v, want %#v", raw["vex"], wantVEX)
			}
			affected := raw["affected"].([]any)[0].(map[string]any)
			if affected["pain"] == nil || affected["remediation"] == nil {
				t.Fatalf("JSON affected = %#v, want pain and remediation", affected)
			}
			if _, ok := decoded["suppressedFindings"]; ok {
				t.Fatalf("JSON has suppressedFindings: %s", buf.String())
			}
		})
	}
}

func TestBuildDedupeKeepsOCIVEXScopedToItsImage(t *testing.T) {
	webRef := sampleContainerRef()
	apiRef := model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "api", ContainerName: "app", ContainerType: "container"}
	inv := sampleInventory()
	inv.Resources = append(inv.Resources, model.ResourceInventory{
		Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "api"},
		Images:   []model.ContainerImage{{Name: "app", ContainerType: "container", ImageRef: "example/api:v1"}},
	})
	inv.Images = append(inv.Images, model.ImageInventory{ImageRef: "example/api:v1", Resources: []model.ResourceRef{apiRef}})

	web := sampleFinding("CVE-2026-33186", "HIGH", 0.7)
	web.VEX = sampleOCIVEX()
	api := sampleFinding("CVE-2026-33186", "HIGH", 0.7)
	api.ImageRef = "example/api:v1"
	api.AffectedResources = []model.ResourceRef{apiRef}

	got := Build(inv, []model.Finding{web, api}, nil, Options{GeneratedAt: fixedTime(), View: ViewFindings, Dedupe: true})
	if len(got.Findings) != 2 {
		t.Fatalf("Findings = %#v, want the VEX-annotated image kept apart from the un-annotated one", got.Findings)
	}
	for _, finding := range got.Findings {
		switch finding.ImageRef {
		case "example/web:v1":
			if finding.VEX == nil || len(finding.AffectedResources) != 1 || finding.AffectedResources[0] != webRef {
				t.Fatalf("web finding = %#v, want its own VEX statement and resource", finding)
			}
		case "example/api:v1":
			if finding.VEX != nil {
				t.Fatalf("api finding VEX = %#v, want none", finding.VEX)
			}
		default:
			t.Fatalf("unexpected finding image %q", finding.ImageRef)
		}
	}
}

func TestRenderJSONWritesSelectedView(t *testing.T) {
	published := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.Target = "/usr/bin/app"
	finding.TargetClass = "lang-pkgs"
	finding.TargetType = "gobinary"
	finding.PackageID = "openssl@1.0.0"
	finding.PackagePURL = "pkg:apk/wolfi/openssl@1.0.0"
	finding.PackageUID = "openssl@1.0.0"
	finding.PackagePath = "/usr/lib/libssl.so"
	finding.PackageRelationship = "direct"
	finding.SeveritySource = "wolfi"
	finding.VendorSeverity = map[string]string{"nvd": "CRITICAL", "wolfi": "HIGH"}
	finding.DataSource = &model.VulnerabilityDataSource{ID: "wolfi", Name: "Wolfi SecDB"}
	finding.PrimaryURL = "https://avd.aquasec.com/nvd/cve-2026-0001"
	finding.ScannerFingerprint = "sha256:fingerprint"
	finding.VendorIDs = []string{"WOLFI-2026-0001"}
	finding.PublishedDate = &published
	report := model.Report{GeneratedAt: fixedTime(), Summary: model.Summary{Findings: 1}, Findings: []model.Finding{finding}}
	var buf bytes.Buffer

	if err := RenderJSON(&buf, report); err != nil {
		t.Fatalf("RenderJSON returned error: %v", err)
	}

	var decoded model.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON did not decode: %v\n%s", err, buf.String())
	}
	if len(decoded.Findings) != 1 || decoded.Findings[0].ID != "CVE-2026-0001" {
		t.Fatalf("decoded Findings = %#v, want CVE", decoded.Findings)
	}
	if decoded.Findings[0].PackagePURL != finding.PackagePURL || decoded.Findings[0].PackageUID != finding.PackageUID {
		t.Fatalf("decoded package identity = %q/%q, want %q/%q", decoded.Findings[0].PackagePURL, decoded.Findings[0].PackageUID, finding.PackagePURL, finding.PackageUID)
	}
	got := decoded.Findings[0]
	if got.TargetType != "gobinary" || got.PackageRelationship != "direct" || got.SeveritySource != "wolfi" || got.ScannerFingerprint != "sha256:fingerprint" {
		t.Fatalf("decoded Trivy metadata incomplete: %#v", got)
	}
	if !reflect.DeepEqual(got.VendorSeverity, finding.VendorSeverity) || !reflect.DeepEqual(got.VendorIDs, finding.VendorIDs) || got.DataSource == nil || got.DataSource.ID != "wolfi" {
		t.Fatalf("decoded provenance metadata incomplete: %#v", got)
	}
}

func TestRenderTableIncludesResourceAndEnrichmentColumns(t *testing.T) {
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.Status = "will_not_fix"
	finding.CWEs = []string{"CWE-787", "CWE-79"}
	report := model.Report{Findings: []model.Finding{finding}}
	var buf bytes.Buffer

	if err := RenderTable(&buf, report); err != nil {
		t.Fatalf("RenderTable returned error: %v", err)
	}

	output := buf.String()
	for _, want := range []string{"ID", "PACKAGE", "SEVERITY", "STATUS", "EPSS", "AUTOMATABLE", "CWE", "CVE-2026-0001", "openssl 1.0.0 → no fix", "HIGH", "will_not_fix", "0.700", "CWE-787 (+1)"} {
		if !strings.Contains(output, want) {
			t.Fatalf("table output missing %q:\n%s", want, output)
		}
	}
}

func TestFormatCWEs(t *testing.T) {
	tests := []struct {
		name string
		cwes []string
		want string
	}{
		{name: "none", cwes: nil, want: ""},
		{name: "one", cwes: []string{"CWE-787"}, want: "CWE-787"},
		{name: "many", cwes: []string{"CWE-787", "CWE-79", "CWE-20"}, want: "CWE-787 (+2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatCWEs(tt.cwes); got != tt.want {
				t.Fatalf("formatCWEs(%v) = %q, want %q", tt.cwes, got, tt.want)
			}
		})
	}
}

func TestBuildSummaryCountsFindingsWithSpecificCWE(t *testing.T) {
	inventory := &model.Inventory{
		ContextName: "ctx",
		Resources: []model.ResourceInventory{{
			Resource: sampleContainerRef(),
			Images:   []model.ContainerImage{{Name: "app", ContainerType: "container", ImageRef: "example/web:v1"}},
		}},
	}
	withCWE := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	withCWE.CWEs = []string{"CWE-787"}
	withoutCWE := sampleFinding("CVE-2026-0002", "LOW", 0.1)
	report := Build(inventory, []model.Finding{withCWE, withoutCWE}, nil, Options{GeneratedAt: fixedTime()})

	if report.Summary.Findings != 2 {
		t.Fatalf("Summary.Findings = %d, want 2", report.Summary.Findings)
	}
	if report.Summary.FindingsWithSpecificCWE != 1 {
		t.Fatalf("Summary.FindingsWithSpecificCWE = %d, want 1", report.Summary.FindingsWithSpecificCWE)
	}
}

func TestBuildSummaryIncludesImageScanFailures(t *testing.T) {
	inventory := sampleInventory()
	brokenResource := model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "api", ContainerName: "api", ContainerType: "container"}
	inventory.Images = append(inventory.Images, model.ImageInventory{
		ImageRef:  "example/broken:v1",
		Resources: []model.ResourceRef{brokenResource},
	})
	findings := []model.Finding{sampleFinding("CVE-2026-0001", "HIGH", 0.7)}

	report := Build(inventory, findings, nil, Options{
		GeneratedAt:  fixedTime(),
		FailedImages: []string{"example/broken:v1"},
	})

	got := report.Summary.ImageScans
	if got == nil {
		t.Fatalf("Summary.ImageScans = nil, want populated summary")
	}
	want := model.ImageScanSummary{
		Total:            2,
		Failed:           1,
		Succeeded:        1,
		SucceededPercent: 50,
		FailedImages: []model.FailedImageScan{{
			ImageRef:          "example/broken:v1",
			AffectedResources: []string{"default.Deployment.api.container.api"},
		}},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("Summary.ImageScans = %#v, want %#v", *got, want)
	}
}

func TestBuildSummaryOmitsImageScanSummaryWithoutImages(t *testing.T) {
	report := Build(nil, nil, nil, Options{GeneratedAt: fixedTime()})

	if report.Summary.ImageScans != nil {
		t.Fatalf("Summary.ImageScans = %#v, want nil for empty inventory", report.Summary.ImageScans)
	}
}

func TestRenderClassificationOnlyTableOmitsScoringAndEnrichmentColumns(t *testing.T) {
	classification := &model.AssetClassification{Class: "B", SecurityImpactProfile: "dev-test", SecurityImpactProfileSource: "label"}
	report := model.Report{
		ClassificationOnly: true,
		Findings: []model.Finding{{
			ID:               "CVE-2026-0001",
			ImageRef:         "example/web:v1",
			PackageName:      "openssl",
			InstalledVersion: "1.0.0",
			Severity:         "HIGH",
			Exposure:         &model.Exposure{InternetAccessible: true, Provider: "gke", RouteKind: "Ingress", RouteName: "web"},
			AffectedResources: []model.ResourceRef{
				sampleContainerRef(),
			},
			Affected: []model.Affected{{
				Resource:       sampleContainerRef(),
				Classification: classification,
			}},
		}},
	}
	var buf bytes.Buffer

	if err := RenderTable(&buf, report); err != nil {
		t.Fatalf("RenderTable returned error: %v", err)
	}

	output := buf.String()
	for _, want := range []string{"CLASS", "SECURITY-IMPACT PROFILE", "EXPOSED", "B", "dev-test (label)", "yes"} {
		if !strings.Contains(output, want) {
			t.Fatalf("table output missing %q:\n%s", want, output)
		}
	}
	for _, forbidden := range []string{"PAIN", "REMEDIATION", "EPSS", "AUTOMATABLE", "EXPLOITATION", "TECHNICAL IMPACT"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("table output leaked %q:\n%s", forbidden, output)
		}
	}
}

func TestFormatPackage(t *testing.T) {
	tests := []struct {
		name    string
		finding model.Finding
		want    string
	}{
		{"name installed and fixed", model.Finding{PackageName: "openssl", InstalledVersion: "1.0.0", FixedVersion: "1.1.0"}, "openssl 1.0.0 → 1.1.0"},
		{"no fix", model.Finding{PackageName: "openssl", InstalledVersion: "1.0.0"}, "openssl 1.0.0 → no fix"},
		{"name only", model.Finding{PackageName: "openssl"}, "openssl"},
		{"unknown package", model.Finding{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatPackage(tt.finding); got != tt.want {
				t.Errorf("formatPackage() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRenderTableLabelsCloudFunctionsAsFunctions(t *testing.T) {
	finding := sampleFinding("CVE-2026-0001", "HIGH", 0.7)
	finding.AffectedResources = []model.ResourceRef{{
		APIVersion:    "run.googleapis.com/v1",
		Kind:          "Function",
		Provider:      "gcp-cloud-run",
		Project:       "armory-gss-prod",
		Region:        "us-east4",
		Name:          "processor",
		ContainerName: "worker",
		ContainerType: "container",
	}}
	report := model.Report{Findings: []model.Finding{finding}}
	var buf bytes.Buffer

	if err := RenderTable(&buf, report); err != nil {
		t.Fatalf("RenderTable returned error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Function/armory-gss-prod/us-east4/processor/worker") {
		t.Fatalf("table output should label Cloud Functions as Function, got:\n%s", output)
	}
	if strings.Contains(output, "Service/armory-gss-prod/us-east4/processor/worker") {
		t.Fatalf("table output should not label Cloud Functions as Service:\n%s", output)
	}
}

func TestBuildScoresCloudFunctionsAsN2NLEV(t *testing.T) {
	fnRef := model.ResourceRef{
		APIVersion:    "run.googleapis.com/v1",
		Kind:          "Function",
		Provider:      "gcp-cloud-run",
		Project:       "armory-gss-prod",
		Region:        "us-east4",
		Name:          "processor",
		ContainerName: "worker",
		ContainerType: "container",
	}

	finding := sampleFinding("CVE-2026-9999", "CRITICAL", 0.99)
	finding.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	finding.AffectedResources = []model.ResourceRef{fnRef}

	inv := &model.Inventory{
		Resources: []model.ResourceInventory{{
			Resource: fnRef,
			Labels:   map[string]string{"goog-managed-by": "cloudfunctions"},
			Images: []model.ContainerImage{{
				Name:          "worker",
				ContainerType: "container",
				ImageRef:      "example/processor:v1",
			}},
		}},
		Images: []model.ImageInventory{{
			ImageRef:  "example/processor:v1",
			Resources: []model.ResourceRef{fnRef},
		}},
	}

	exposures := map[model.ResourceRef]model.Exposure{
		fnRef: {InternetAccessible: true, Provider: "gcp-cloud-run"},
	}

	rep := Build(inv, []model.Finding{finding}, exposures, Options{
		GeneratedAt: fixedTime(),
		View:        ViewFindings,
	})

	if len(rep.Findings) != 1 {
		t.Fatalf("len(rep.Findings) = %d, want 1", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.Pain == nil || f.Pain.Tier != "N2" || f.Pain.Word != "Narrow" {
		t.Fatalf("f.Pain = %#v, want N2 Narrow", f.Pain)
	}
	if f.Remediation == nil || f.Remediation.Column != "NLEV" || f.Remediation.Deadline != "192 days" {
		t.Fatalf("f.Remediation = %#v, want NLEV 192 days", f.Remediation)
	}

	// Also verify in ViewResources
	resRep := Build(inv, []model.Finding{finding}, exposures, Options{
		GeneratedAt: fixedTime(),
		View:        ViewResources,
	})
	if len(resRep.Resources) != 1 {
		t.Fatalf("len(resRep.Resources) = %d, want 1", len(resRep.Resources))
	}
	if len(resRep.Resources[0].Findings) != 1 {
		t.Fatalf("len(resRep.Resources[0].Findings) = %d, want 1", len(resRep.Resources[0].Findings))
	}
	rf := resRep.Resources[0].Findings[0]
	if rf.Pain == nil || rf.Pain.Tier != "N2" {
		t.Fatalf("resource finding Pain = %#v, want N2", rf.Pain)
	}
	if rf.Remediation == nil || rf.Remediation.Column != "NLEV" {
		t.Fatalf("resource finding Remediation = %#v, want NLEV", rf.Remediation)
	}
}

func sampleInventory() *model.Inventory {
	privileged := true
	return &model.Inventory{
		ContextName: "test-context",
		Resources: []model.ResourceInventory{{
			Resource: model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "web"},
			Labels:   map[string]string{"app": "web"},
			Images: []model.ContainerImage{{
				Name:          "app",
				ContainerType: "container",
				ImageRef:      "example/web:v1",
				Security:      &model.ContainerSecurity{Privileged: &privileged},
			}},
		}},
		Images: []model.ImageInventory{{
			ImageRef:  "example/web:v1",
			Resources: []model.ResourceRef{sampleContainerRef()},
		}},
	}
}

func sampleFinding(id, severity string, epssScore float64) model.Finding {
	return model.Finding{
		ID:               id,
		ImageRef:         "example/web:v1",
		PackageName:      "openssl",
		InstalledVersion: "1.0.0",
		Severity:         severity,
		EPSS:             &model.EPSS{Score: epssScore},
		Vulnrichment:     &model.Vulnrichment{Automatable: "yes", Exploitation: "active", TechnicalImpact: "total"},
		AffectedResources: []model.ResourceRef{
			sampleContainerRef(),
		},
	}
}

func sampleContainerRef() model.ResourceRef {
	return model.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "web", ContainerName: "app", ContainerType: "container"}
}

func fixedTime() time.Time {
	return time.Date(2026, 6, 25, 12, 0, 0, 0, time.UTC)
}

func TestImageRulesUseTheResourcesOwnImage(t *testing.T) {
	sc := scoring.Default()
	sc.ImageRules = []scoring.ImageRule{{Match: "pi", SecurityImpactProfile: "CR:L/IR:L/AR:L"}}
	resource := model.ResourceRef{Provider: "docker-swarm", Kind: "Service", Namespace: "app", Name: "app_worker"}
	ref := resource
	ref.ContainerName = "app_worker"
	ref.ContainerType = "container"
	inventory := &model.Inventory{Resources: []model.ResourceInventory{{
		Resource: resource,
		Images:   []model.ContainerImage{{Name: "app_worker", ContainerType: "container", ImageRef: "registry.example.com/pi:1.2"}},
	}}}

	// A deduplicated finding can carry another image as its survivor; the
	// rule must match the image this resource actually runs.
	finding := model.Finding{ImageRef: "registry.example.com/other:9", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	pain, _ := scoreAsset(sc, workloadLabelIndex(inventory), nil, ref, finding, false)
	if pain.SecurityImpactProfileSource != "imageRule" || pain.CR != "L" {
		t.Fatalf("pain = %+v, want the pi imageRule", pain)
	}
}

func TestBuildSummarySeparatesSkippedCompletedJobImages(t *testing.T) {
	ref := model.ResourceRef{APIVersion: "batch/v1", Kind: "Job", Namespace: "default", Name: "migration", ContainerType: "container", ContainerName: "runner"}
	inventory := &model.Inventory{Images: []model.ImageInventory{
		{ImageRef: "current:v1"},
		{ImageRef: "broken:v1"},
		{ImageRef: "pruned:v1", Resources: []model.ResourceRef{ref}},
	}}
	report := Build(inventory, nil, nil, Options{FailedImages: []string{"broken:v1"}, SkippedImages: []string{"pruned:v1"}})
	got := report.Summary.ImageScans
	if got.Total != 3 || got.Succeeded != 1 || got.Failed != 1 || got.Skipped != 1 || got.SucceededPercent != 33.33 {
		t.Fatalf("scan counts = %+v", got)
	}
	if len(got.SkippedImages) != 1 || got.SkippedImages[0].ImageRef != "pruned:v1" || !reflect.DeepEqual(got.SkippedImages[0].AffectedResources, []string{"default.Job.migration.container.runner"}) {
		t.Fatalf("skipped image context = %+v", got.SkippedImages)
	}
}

func TestBuildAWSLambdaFindingUsesPAINAndReachability(t *testing.T) {
	const fnARN = "arn:aws:lambda:us-east-1:123456789012:function:payments"
	const imgRef = "123456789012.dkr.ecr.us-east-1.amazonaws.com/payments@sha256:aaa"
	ref := model.ResourceRef{
		APIVersion:  "lambda.amazonaws.com/v1",
		Kind:        "Function",
		Provider:    "aws-lambda",
		Region:      "us-east-1",
		Name:        "payments",
		UID:         fnARN,
		CanonicalID: fnARN,
		DisplayID:   fnARN,
	}
	cRef := ref
	cRef.ContainerName, cRef.ContainerType = "$LATEST", "container"

	inv := &model.Inventory{
		ContextName: "lambda",
		Cloud:       model.NewCloudContext("aws", "123456789012", []string{"us-east-1"}),
		Resources: []model.ResourceInventory{{
			Resource: ref,
			Labels: map[string]string{
				"vdr.fedramp.io/security-impact-profile": "CR:H/IR:H/AR:H",
				"vdr.fedramp.io/multi-agency":            "true",
			},
			Images: []model.ContainerImage{{Name: "$LATEST", ContainerType: "container", ImageRef: imgRef}},
		}},
		Images: []model.ImageInventory{{ImageRef: imgRef, Platform: "linux/amd64", Resources: []model.ResourceRef{cRef}}},
	}
	finding := model.Finding{
		ID:                "CVE-2026-9999",
		ImageRef:          imgRef,
		PackageName:       "openssl",
		InstalledVersion:  "3.0.1",
		Severity:          "CRITICAL",
		CVSSVector:        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		EPSS:              &model.EPSS{Score: 0.9},
		Vulnrichment:      &model.Vulnrichment{Exploitation: "active"},
		AffectedResources: []model.ResourceRef{cRef},
	}
	exposures := map[model.ResourceRef]model.Exposure{
		cRef: {Provider: "aws-lambda", InternetAccessible: true, AssessmentStatus: "assessed", AssessmentBasis: "observed"},
	}

	got := Build(inv, []model.Finding{finding}, exposures, Options{GeneratedAt: fixedTime(), MinEPSS: -1})
	if len(got.Findings) != 1 || got.Findings[0].Pain == nil || got.Findings[0].Remediation == nil {
		t.Fatalf("findings = %+v", got.Findings)
	}
	if got.Findings[0].Pain.Tier != "N5" || got.Findings[0].Pain.Word != "Debilitating" {
		t.Fatalf("Lambda PAIN = %+v, want N5/Debilitating (must not be forced to N2/Narrow)", got.Findings[0].Pain)
	}
	if !got.Findings[0].Remediation.LEV || !got.Findings[0].Remediation.IRV || got.Findings[0].Remediation.Column != "LEV+IRV" {
		t.Fatalf("Lambda remediation = %+v, want LEV+IRV", got.Findings[0].Remediation)
	}
}

func TestBuildSummaryOmitsImageScansInReachabilityOnlyMode(t *testing.T) {
	inv := sampleInventory()
	got := Build(inv, nil, nil, Options{GeneratedAt: fixedTime(), ReachabilityOnly: true})
	if got.Summary.ImageScans != nil {
		t.Fatalf("Summary.ImageScans = %+v, want nil in reachability-only mode", got.Summary.ImageScans)
	}
}

func TestBuildSummaryAttributesMultiArchFailureToFailedPlatformOnly(t *testing.T) {
	const imageRef = "123456789012.dkr.ecr.us-east-1.amazonaws.com/shared@sha256:aaa"
	amdARN := "arn:aws:lambda:us-east-1:123456789012:function:fn-amd"
	armARN := "arn:aws:lambda:us-east-1:123456789012:function:fn-arm"
	amdRef := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: "us-east-1", Name: "fn-amd", UID: amdARN, CanonicalID: amdARN, ContainerType: "container", ContainerName: "$LATEST"}
	armRef := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: "us-east-1", Name: "fn-arm", UID: armARN, CanonicalID: armARN, ContainerType: "container", ContainerName: "$LATEST"}

	inv := &model.Inventory{
		Images: []model.ImageInventory{
			{ImageRef: imageRef, Platform: "linux/amd64", Resources: []model.ResourceRef{amdRef}},
			{ImageRef: imageRef, Platform: "linux/arm64", Resources: []model.ResourceRef{armRef}},
		},
	}
	got := Build(inv, nil, nil, Options{
		GeneratedAt:      fixedTime(),
		FailedImageScans: []model.FailedImageScan{{ImageRef: imageRef, Platform: "linux/arm64"}},
	})
	scans := got.Summary.ImageScans
	if scans == nil || scans.Total != 2 || scans.Succeeded != 1 || scans.Failed != 1 || scans.SucceededPercent != 50 {
		t.Fatalf("ImageScans = %+v", scans)
	}
	want := []model.FailedImageScan{{
		ImageRef:          imageRef,
		Platform:          "linux/arm64",
		AffectedResources: []string{"lambda:" + armARN},
	}}
	if !reflect.DeepEqual(scans.FailedImages, want) {
		t.Fatalf("FailedImages = %+v, want %+v", scans.FailedImages, want)
	}
}
