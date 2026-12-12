package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

func sampleCycloneDXReport() model.Report {
	automount := false
	replicas := int32(3)
	published := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	modified := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	return model.Report{
		ReportSchemaVersion: "3",
		GeneratedAt:         time.Date(2026, 6, 28, 14, 0, 0, 0, time.UTC),
		ContextName:         "prod-cluster",
		Class:               "B",
		ChainCatalog: &model.ChainCatalogMetadata{
			SchemaVersion: "1",
			CAPECVersion:  "3.9",
			CAPECSHA256:   "capec-hash",
			ATTACKVersion: "19.1",
			ATTACKSHA256:  "attack-hash",
		},
		Summary: model.Summary{ChainTaxonomy: &model.ChainTaxonomySummary{
			TransitionCandidates: 1,
			EntrypointCandidates: 1,
			UniqueEntrypointCVEs: 1,
		}},
		CAPECTransitions: []model.CAPECTransitionCandidate{{
			Resource: model.ResourceRef{
				Kind:          "Deployment",
				Namespace:     "default",
				Name:          "payments-api",
				ContainerName: "app",
			},
			CandidateClass: "external_to_follow_on",
			Upstream: model.CAPECTransitionEndpoint{
				ID:                 "CVE-2026-30303",
				Role:               "candidate_entrypoint",
				Findings:           []model.CAPECTransitionFindingReference{{PackageName: "libssl"}},
				CWEIDs:             []string{"CWE-787"},
				AttackVector:       "N",
				PrivilegesRequired: "N",
			},
			Downstream: model.CAPECTransitionEndpoint{
				ID:                 "CVE-2026-40404",
				Role:               "candidate_follower",
				Findings:           []model.CAPECTransitionFindingReference{{PackageName: "helper"}},
				CWEIDs:             []string{"CWE-648"},
				AttackVector:       "L",
				PrivilegesRequired: "L",
			},
			SourceCAPECID:              "CAPEC-100",
			SourceCAPECName:            "Overflow Buffers",
			TargetCAPECID:              "CAPEC-234",
			TargetCAPECName:            "Hijacking a Privileged Process",
			Relationship:               "CanPrecede",
			UpstreamInternetAccessible: true,
			EvidenceLevel:              "pattern_level_candidate",
			Confidence:                 "low",
			ReviewRequired:             true,
			ReasonCodes:                []string{"same-exact-resource", "explicit-capec-can-precede"},
			PolicyVersion:              "capec-transition-v1",
		}},
		Resources: []model.ResourceReport{
			{
				Resource: model.ResourceRef{
					Kind:          "Deployment",
					Namespace:     "default",
					Name:          "payments-api",
					ContainerName: "app",
				},
				Images: []model.ContainerImage{{Name: "app", ImageRef: "registry.example.com/payments-api:2.4.1"}},
				Exposure: &model.Exposure{
					InternetAccessible: true,
					Evidence:           []string{"HTTPRoute public/payments -> Service default/payments-api:8080"},
					Routes: []model.RouteMetadata{{
						BackendProtocol:        "http",
						BackendProtocolVersion: "HTTP2",
						ALPN:                   []string{"h2"},
					}},
				},
				Posture: &model.WorkloadPosture{
					SecurityContext: &model.PostureSecurityContext{
						RunAsNonRoot:        true,
						DroppedCapabilities: []string{"ALL"},
					},
					Workload: &model.PostureWorkload{Replicas: &replicas, ReadinessProbe: true},
					Identity: &model.PostureIdentity{
						ServiceAccountName:           "payments",
						AutomountServiceAccountToken: &automount,
					},
					NetworkPolicy: &model.PostureNetworkPolicy{
						SelectedByEgressPolicy: true,
						EgressAllowedCIDRs:     []string{"10.0.0.0/8"},
					},
				},
				Findings: []model.Finding{
					{
						ID:                  "CVE-2026-30303",
						ImageRef:            "registry.example.com/payments-api:2.4.1",
						Target:              "/usr/bin/payments-api",
						TargetClass:         "lang-pkgs",
						TargetType:          "gobinary",
						PackageID:           "libssl@3.2.1-r0",
						PackageName:         "libssl",
						PackagePURL:         "pkg:apk/wolfi/libssl@3.2.1-r0",
						PackageUID:          "libssl@3.2.1-r0",
						PackagePath:         "/usr/lib/libssl.so",
						PackageRelationship: "direct",
						Severity:            "HIGH",
						SeveritySource:      "wolfi",
						VendorSeverity:      map[string]string{"nvd": "CRITICAL", "wolfi": "HIGH"},
						DataSource:          &model.VulnerabilityDataSource{ID: "wolfi", Name: "Wolfi SecDB", URL: "https://packages.wolfi.dev/os/security.json", BaseID: "osv"},
						PrimaryURL:          "https://avd.aquasec.com/nvd/cve-2026-30303",
						ScannerFingerprint:  "sha256:scanner-fingerprint",
						VendorIDs:           []string{"GHSA-abcd-1234-5678", "WOLFI-2026-30303"},
						PublishedDate:       &published,
						LastModifiedDate:    &modified,
						CVSSVector:          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
						CWEs:                []string{"CWE-787", "CWE-79"},
						ChainTaxonomy: &model.ChainTaxonomyEvidence{
							Status:             "mapped",
							TaxonomyRole:       "producer_candidate",
							Ambiguity:          "none",
							PredecessorStatus:  "not_declared",
							SuccessorStatus:    "present",
							CAPECIDs:           []string{"CAPEC-100"},
							ATTACKTechniqueIDs: []string{"T1059"},
							ATTACKTactics:      []string{"execution"},
							SuccessorCAPECIDs:  []string{"CAPEC-234"},
							ReasonCodes:        []string{"capec-mapped", "explicit-capec-successor"},
							PolicyVersion:      "chain-taxonomy-v1",
							Paths: []model.ChainTaxonomyPath{{
								CWEID:       "CWE-787",
								CAPECID:     "CAPEC-100",
								CAPECName:   "Overflow Buffers",
								Abstraction: "Standard",
							}},
						},
						Pain: &model.Pain{
							Tier:                              "N4",
							Word:                              "Debilitating",
							SecurityImpactProfile:             "web-service",
							SecurityImpactProfileRequirements: "CR:H/IR:H/AR:M",
							SecurityRequirementsCeiling:       "CR:M/IR:M/AR:L",
							SecurityRequirementsCeilingSource: "configMap",
							Recalculated:                      true,
						},
						Remediation: &model.Remediation{Column: "LEV+IRV", LEV: true, IRV: true, DeadlineDays: 3},
					},
				},
			},
		},
		SuppressedFindings: []model.Finding{
			{
				ID:          "CVE-2026-10101",
				ImageRef:    "registry.example.com/payments-api:2.4.1",
				PackageName: "parser",
				Severity:    "CRITICAL",
				CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				Suppressed:  true,
				Suppression: &model.Suppression{
					Source:        "vex",
					Status:        "not_affected",
					Justification: "code_not_reachable",
				},
				WouldHaveBeenPain:        &model.Pain{Tier: "N5", Word: "Debilitating", SecurityImpactProfile: "web-service"},
				WouldHaveBeenRemediation: &model.Remediation{Column: "LEV+IRV", LEV: true, IRV: true, DeadlineDays: 1},
				Affected: []model.Affected{{
					Resource: model.ResourceRef{
						Kind:          "Deployment",
						Namespace:     "default",
						Name:          "payments-api",
						ContainerName: "app",
					},
					Exposure: &model.Exposure{InternetAccessible: true},
				}},
			},
		},
	}
}

func TestToCycloneDXStructure(t *testing.T) {
	doc := ToCycloneDX(sampleCycloneDXReport())

	if doc.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat = %q, want CycloneDX", doc.BOMFormat)
	}
	if doc.SpecVersion != "1.6" {
		t.Errorf("specVersion = %q, want 1.6", doc.SpecVersion)
	}
	if doc.Version != 1 {
		t.Errorf("version = %d, want 1", doc.Version)
	}
	if doc.Metadata == nil || doc.Metadata.Tools == nil || len(doc.Metadata.Tools.Components) == 0 {
		t.Fatalf("metadata.tools.components missing")
	}
	if got := doc.Metadata.Tools.Components[0].Name; got != "trivy-plugin-vdr" {
		t.Errorf("tool name = %q, want trivy-plugin-vdr", got)
	}
	toolProps := propMap(doc.Metadata.Tools.Components[0].Properties)
	if toolProps["vdr:reportSchemaVersion"] != "3" ||
		toolProps["vdr:chainCatalogCAPECVersion"] != "3.9" ||
		toolProps["vdr:chainCatalogATTACKVersion"] != "19.1" ||
		toolProps["vdr:capecTransitionCandidateCount"] != "1" ||
		toolProps["vdr:capecEntrypointCandidateCount"] != "1" ||
		toolProps["vdr:capecUniqueEntrypointCVECount"] != "1" ||
		!strings.Contains(toolProps["vdr:capecTransitionCandidates"], `"sourceCapecId":"CAPEC-100"`) ||
		!strings.Contains(toolProps["vdr:capecTransitionCandidates"], `"role":"candidate_entrypoint"`) {
		t.Errorf("tool properties = %#v, want report/catalog provenance", toolProps)
	}
	if doc.Metadata.Timestamp != "2026-06-28T14:00:00Z" {
		t.Errorf("timestamp = %q, want 2026-06-28T14:00:00Z", doc.Metadata.Timestamp)
	}
	if len(doc.Components) != 1 {
		t.Fatalf("components = %d, want 1", len(doc.Components))
	}
}

func TestToCycloneDXEmitsCloudProperties(t *testing.T) {
	report := sampleCycloneDXReport()
	report.Cloud = model.NewCloudContext("aws", "123456789012", []string{"us-east-1"})

	doc := ToCycloneDX(report)

	toolProps := propMap(doc.Metadata.Tools.Components[0].Properties)
	if toolProps["vdr:cloudProvider"] != "aws" ||
		toolProps["vdr:cloudAccountType"] != "account" ||
		toolProps["vdr:cloudAccountId"] != "123456789012" ||
		toolProps["vdr:cloudRegions"] != "us-east-1" {
		t.Errorf("tool properties = %#v, want cloud scope", toolProps)
	}
	multiRegion := sampleCycloneDXReport()
	multiRegion.Cloud = model.NewCloudContext("aws", "123456789012", []string{"us-west-2", "us-east-1"})
	if got := propMap(ToCycloneDX(multiRegion).Metadata.Tools.Components[0].Properties)["vdr:cloudRegions"]; got != "us-east-1,us-west-2" {
		t.Errorf("vdr:cloudRegions = %q, want us-east-1,us-west-2", got)
	}
	if len(doc.Components) != 1 {
		t.Fatalf("components = %d, want 1", len(doc.Components))
	}
	assetProps := propMap(doc.Components[0].Properties)
	if assetProps["vdr:cloudProvider"] != "aws" ||
		assetProps["vdr:cloudAccountType"] != "account" ||
		assetProps["vdr:cloudAccountId"] != "123456789012" ||
		assetProps["vdr:cloudRegion"] != "us-east-1" {
		t.Errorf("asset properties = %#v, want per-asset cloud scope", assetProps)
	}

	// Without a cloud scope, none of the properties are emitted.
	plain := ToCycloneDX(sampleCycloneDXReport())
	for _, name := range []string{"vdr:cloudProvider", "vdr:cloudAccountType", "vdr:cloudAccountId", "vdr:cloudRegions"} {
		if _, ok := propMap(plain.Metadata.Tools.Components[0].Properties)[name]; ok {
			t.Errorf("tool property %s present without cloud scope", name)
		}
	}
	if _, ok := propMap(plain.Components[0].Properties)["vdr:cloudRegion"]; ok {
		t.Errorf("asset cloud property present without cloud scope")
	}
}

func TestToCycloneDXEmitsClusterName(t *testing.T) {
	report := sampleCycloneDXReport()
	report.ClusterName = "prod"
	if got := propMap(ToCycloneDX(report).Metadata.Tools.Components[0].Properties)["vdr:clusterName"]; got != "prod" {
		t.Errorf("vdr:clusterName = %q, want prod", got)
	}
	if _, ok := propMap(ToCycloneDX(sampleCycloneDXReport()).Metadata.Tools.Components[0].Properties)["vdr:clusterName"]; ok {
		t.Errorf("vdr:clusterName present without a cluster name")
	}
}

func TestToCycloneDXOneVulnPerCVEAsset(t *testing.T) {
	doc := ToCycloneDX(sampleCycloneDXReport())

	// One active + one suppressed finding, each on the same single asset.
	if len(doc.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities = %d, want 2", len(doc.Vulnerabilities))
	}
	seen := map[string]int{}
	assetRef := assetBOMRef(model.ResourceRef{Kind: "Deployment", Namespace: "default", Name: "payments-api", ContainerName: "app"})
	for _, v := range doc.Vulnerabilities {
		if len(v.Affects) != 1 {
			t.Fatalf("vuln %s: affects = %d, want 1", v.ID, len(v.Affects))
		}
		if v.Affects[0].Ref != assetRef {
			t.Errorf("vuln %s: affects ref = %q, want %q", v.ID, v.Affects[0].Ref, assetRef)
		}
		key := v.ID + "|" + v.Affects[0].Ref
		seen[key]++
		if seen[key] > 1 {
			t.Errorf("duplicate (CVE, asset) pair: %s", key)
		}
	}
}

func TestToCycloneDXAnalysisMapping(t *testing.T) {
	doc := ToCycloneDX(sampleCycloneDXReport())

	active := findVuln(t, doc, "CVE-2026-30303")
	if active.Analysis == nil || active.Analysis.State != "exploitable" {
		t.Errorf("active analysis state = %+v, want exploitable", active.Analysis)
	}

	suppressed := findVuln(t, doc, "CVE-2026-10101")
	if suppressed.Analysis == nil {
		t.Fatal("suppressed vuln has no analysis")
	}
	if suppressed.Analysis.State != "not_affected" {
		t.Errorf("suppressed state = %q, want not_affected", suppressed.Analysis.State)
	}
	if suppressed.Analysis.Justification != "code_not_reachable" {
		t.Errorf("suppressed justification = %q, want code_not_reachable", suppressed.Analysis.Justification)
	}
}

func TestToCycloneDXVDRProperties(t *testing.T) {
	doc := ToCycloneDX(sampleCycloneDXReport())

	comp := doc.Components[0]
	compProps := propMap(comp.Properties)
	wantAsset := map[string]string{
		"vdr:assetInternetReachable":                        "true",
		"vdr:exposedBackendProtocol":                        "http",
		"vdr:exposedBackendProtocolVersion":                 "HTTP2",
		"vdr:exposedBackendAlpn":                            "h2",
		"vdr:posture:securityContext:runAsNonRoot":          "true",
		"vdr:posture:workload:replicas":                     "3",
		"vdr:posture:identity:serviceAccountName":           "payments",
		"vdr:posture:networkPolicy:egressAllowedCidrs":      "10.0.0.0/8",
		"vdr:posture:identity:automountServiceAccountToken": "false",
	}
	for k, want := range wantAsset {
		if got := compProps[k]; got != want {
			t.Errorf("component property %s = %q, want %q", k, got, want)
		}
	}
	if _, ok := compProps["vdr:routeEvidence"]; !ok {
		t.Errorf("component missing vdr:routeEvidence")
	}

	active := findVuln(t, doc, "CVE-2026-30303")
	vulnProps := propMap(active.Properties)
	wantVuln := map[string]string{
		"vdr:pain":                              "N4",
		"vdr:securityImpactProfile":             "web-service",
		"vdr:securityImpactProfileRequirements": "CR:H/IR:H/AR:M",
		"vdr:securityRequirementsCeiling":       "CR:M/IR:M/AR:L",
		"vdr:securityRequirementsCeilingSource": "configMap",
		"vdr:painRecalculated":                  "true",
		"vdr:cwes":                              "CWE-787,CWE-79",
		"vdr:chainTaxonomyStatus":               "mapped",
		"vdr:chainTaxonomyRole":                 "producer_candidate",
		"vdr:chainTaxonomyAmbiguity":            "none",
		"vdr:chainTaxonomyPredecessorStatus":    "not_declared",
		"vdr:chainTaxonomySuccessorStatus":      "present",
		"vdr:chainTaxonomyCAPECs":               "CAPEC-100",
		"vdr:chainTaxonomyATTACKTechniques":     "T1059",
		"vdr:chainTaxonomyATTACKTactics":        "execution",
		"vdr:chainTaxonomySuccessors":           "CAPEC-234",
		"vdr:chainTaxonomyReasons":              "capec-mapped,explicit-capec-successor",
		"vdr:chainTaxonomyPolicy":               "chain-taxonomy-v1",
		"vdr:chainTaxonomyPaths":                `[{"cweId":"CWE-787","capecId":"CAPEC-100","capecName":"Overflow Buffers","abstraction":"Standard"}]`,
		"vdr:target":                            "/usr/bin/payments-api",
		"vdr:targetClass":                       "lang-pkgs",
		"vdr:targetType":                        "gobinary",
		"vdr:packageId":                         "libssl@3.2.1-r0",
		"vdr:affectedPackagePurl":               "pkg:apk/wolfi/libssl@3.2.1-r0",
		"vdr:affectedPackageUid":                "libssl@3.2.1-r0",
		"vdr:affectedPackagePath":               "/usr/lib/libssl.so",
		"vdr:affectedPackageRelationship":       "direct",
		"vdr:severitySource":                    "wolfi",
		"vdr:vendorSeverity":                    "nvd=CRITICAL,wolfi=HIGH",
		"vdr:dataSourceId":                      "wolfi",
		"vdr:dataSourceName":                    "Wolfi SecDB",
		"vdr:dataSourceUrl":                     "https://packages.wolfi.dev/os/security.json",
		"vdr:dataSourceBaseId":                  "osv",
		"vdr:primaryUrl":                        "https://avd.aquasec.com/nvd/cve-2026-30303",
		"vdr:scannerFingerprint":                "sha256:scanner-fingerprint",
		"vdr:vendorIds":                         "GHSA-abcd-1234-5678,WOLFI-2026-30303",
		"vdr:remediationTrack":                  "LEV+IRV",
		"vdr:findingInternetReachable":          "true",
		"vdr:reachabilityDecision":              "insufficient_evidence_to_downgrade",
	}
	for k, want := range wantVuln {
		if got := vulnProps[k]; got != want {
			t.Errorf("vuln property %s = %q, want %q", k, got, want)
		}
	}
	// Numeric cwes array.
	if len(active.CWEs) != 2 || active.CWEs[0] != 79 || active.CWEs[1] != 787 {
		t.Errorf("cwes = %v, want [79 787]", active.CWEs)
	}
	// CVSS rating.
	if len(active.Ratings) != 1 || active.Ratings[0].Method != "CVSSv31" || active.Ratings[0].Severity != "high" {
		t.Errorf("ratings = %+v, want one CVSSv31/high", active.Ratings)
	}
	if active.Ratings[0].Source == nil || active.Ratings[0].Source.Name != "wolfi" {
		t.Errorf("rating source = %+v, want wolfi", active.Ratings[0].Source)
	}
	if active.Source == nil || active.Source.Name != "Wolfi SecDB" || active.Source.URL != "https://packages.wolfi.dev/os/security.json" {
		t.Errorf("vulnerability source = %+v, want Wolfi SecDB", active.Source)
	}
	if active.Published != "2026-01-02T03:04:05Z" || active.Updated != "2026-02-03T04:05:06Z" {
		t.Errorf("published/updated = %q/%q", active.Published, active.Updated)
	}
}

func TestToCycloneDXDeterministic(t *testing.T) {
	var first bytes.Buffer
	if err := RenderCycloneDX(&first, sampleCycloneDXReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	for i := 0; i < 5; i++ {
		var buf bytes.Buffer
		if err := RenderCycloneDX(&buf, sampleCycloneDXReport()); err != nil {
			t.Fatalf("render: %v", err)
		}
		if !bytes.Equal(first.Bytes(), buf.Bytes()) {
			t.Fatalf("non-deterministic output on iteration %d", i)
		}
	}
}

func TestRenderCycloneDXValidJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderCycloneDX(&buf, sampleCycloneDXReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(buf.Bytes(), &generic); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	for _, key := range []string{"bomFormat", "specVersion", "version", "components", "vulnerabilities"} {
		if _, ok := generic[key]; !ok {
			t.Errorf("output missing required key %q", key)
		}
	}
}

func TestToCycloneDXOmitsAssetInternetReachableWhenUnassessed(t *testing.T) {
	const fnARN = "arn:aws:lambda:us-east-1:123456789012:function:payments"
	rep := model.Report{
		GeneratedAt: fixedTime(),
		Resources: []model.ResourceReport{{
			Resource: model.ResourceRef{
				Provider:      "aws-lambda",
				Kind:          "Function",
				Region:        "us-east-1",
				Name:          "payments",
				UID:           fnARN,
				CanonicalID:   fnARN,
				ContainerName: "$LATEST",
				ContainerType: "container",
			},
			Exposure: &model.Exposure{
				Provider:           "aws-lambda",
				InternetAccessible: false,
				AssessmentStatus:   "unassessed",
				Evidence:           []string{"No supported public API Gateway route, Function URL, or Lambda reachability tag"},
			},
			Findings: []model.Finding{{
				ID:               "CVE-2026-0001",
				PackageName:      "openssl",
				InstalledVersion: "3.0.1",
				Severity:         "HIGH",
			}},
		}},
	}
	doc := ToCycloneDX(rep)
	if len(doc.Components) == 0 {
		t.Fatalf("expected asset component in CycloneDX document")
	}
	props := propMap(doc.Components[0].Properties)
	if val, ok := props["vdr:assetInternetReachable"]; ok {
		t.Fatalf("unassessed exposure emitted vdr:assetInternetReachable=%q, want omitted", val)
	}
	if !strings.Contains(props["vdr:routeEvidence"], "No supported public API Gateway route") {
		t.Fatalf("expected routeEvidence to remain present, got %q", props["vdr:routeEvidence"])
	}
}

func TestToCycloneDXEmitsTlsPassthroughProperty(t *testing.T) {
	http1 := model.RouteMetadata{BackendProtocol: "HTTP", BackendProtocolVersion: "HTTP1", ALPN: []string{"http/1.1"}}
	http2 := model.RouteMetadata{BackendProtocol: "HTTPS", BackendProtocolVersion: "HTTP2", ALPN: []string{"h2"}}
	passthrough := model.RouteMetadata{Kind: "Ingress", Name: "passthrough-ing", TLSPassthrough: true}
	unknown := model.RouteMetadata{Kind: "Ingress", Name: "unknown-ing"}

	// Passthrough wins and suppresses scalar HTTP1 regardless of route ordering.
	for _, routes := range [][]model.RouteMetadata{{passthrough}, {http1, passthrough}, {passthrough, http1}} {
		rep := sampleCycloneDXReport()
		rep.Resources[0].Exposure.Routes = routes
		doc := ToCycloneDX(rep)
		props := propMap(doc.Components[0].Properties)
		if props["vdr:exposedTlsPassthrough"] != "true" {
			t.Fatalf("routes=%#v: vdr:exposedTlsPassthrough = %q, want true", routes, props["vdr:exposedTlsPassthrough"])
		}
		for _, suppressed := range []string{"vdr:exposedBackendProtocol", "vdr:exposedBackendProtocolVersion", "vdr:exposedBackendAlpn"} {
			if got, ok := props[suppressed]; ok {
				t.Fatalf("routes=%#v: expected %s omitted on TLS passthrough, got %q", routes, suppressed, got)
			}
		}
	}

	// Conflicting protocols or known+unknown routes withhold conflicting scalar claims in every ordering.
	for _, routes := range [][]model.RouteMetadata{{http1, http2}, {http2, http1}, {http1, unknown}, {unknown, http1}} {
		rep := sampleCycloneDXReport()
		rep.Resources[0].Exposure.Routes = routes
		doc := ToCycloneDX(rep)
		props := propMap(doc.Components[0].Properties)
		for _, key := range []string{"vdr:exposedBackendProtocol", "vdr:exposedBackendProtocolVersion", "vdr:exposedBackendAlpn", "vdr:exposedTlsPassthrough"} {
			if got, ok := props[key]; ok {
				t.Fatalf("routes=%#v: expected %s omitted on mixed/unknown routes, got %q", routes, key, got)
			}
		}
	}
}

func findVuln(t *testing.T, doc cdxDocument, id string) cdxVulnerability {
	t.Helper()
	for _, v := range doc.Vulnerabilities {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vulnerability %q not found", id)
	return cdxVulnerability{}
}

func propMap(props []cdxProperty) map[string]string {
	out := map[string]string{}
	for _, p := range props {
		out[p.Name] = p.Value
	}
	return out
}
