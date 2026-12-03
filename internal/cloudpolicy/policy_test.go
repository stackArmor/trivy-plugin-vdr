package cloudpolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/report"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scoring"
)

type contractCase struct {
	Name, Provider, Account, Region, Kind, UID, ResourceName, Profile, Class string
	Labels                                                                   map[string]string
	MultiAgency                                                              bool
}

func contract(t *testing.T) (string, []contractCase) {
	t.Helper()
	data, err := os.ReadFile("testdata/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Policy string
		Cases  []contractCase
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture.Policy, fixture.Cases
}

func inventory(c contractCase) *model.Inventory {
	provider := "aws-ecs"
	if c.Provider == "gcp" {
		provider = "gcp-cloud-run"
	}
	return &model.Inventory{Cloud: model.NewCloudContext(c.Provider, c.Account, []string{c.Region}), Resources: []model.ResourceInventory{{Resource: model.ResourceRef{Provider: provider, Project: c.Account, Region: c.Region, Kind: c.Kind, Name: c.ResourceName, UID: c.UID}, Labels: c.Labels}}}
}

func apply(t *testing.T, policy string, inv *model.Inventory, config *scoring.Config) error {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "vdr-cloud.yaml")
	if err := os.WriteFile(filename, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	return Apply(filename, inv, config, map[model.ResourceRef]model.Exposure{})
}

func TestSharedTSWContract(t *testing.T) {
	policy, cases := contract(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			inv := inventory(c)
			config := scoring.Default()
			thresholds := config.WordThresholds
			if err := apply(t, policy, inv, config); err != nil {
				t.Fatal(err)
			}
			assignment := inv.CloudPolicy.Assignments[0]
			if assignment.SecurityImpactProfile != c.Profile || assignment.Class != c.Class || assignment.MultiAgency != c.MultiAgency {
				t.Fatalf("assignment=%#v", assignment)
			}
			if len(inv.CloudPolicy.SHA256) != 64 || config.WordThresholds != thresholds {
				t.Fatal("missing policy digest or modified scoring calibration")
			}
			result := config.Score(scoring.Input{Labels: inv.Resources[0].Labels, ClassificationSources: inv.Resources[0].ClassificationSources, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
			if result.SecurityImpactProfile != c.Profile || !strings.HasPrefix(result.SecurityImpactProfileSource, "cloudPolicy:") {
				t.Fatalf("scoring did not use resolved policy: %#v", result)
			}
		})
	}
}

func TestResolvedPolicyReachesTheFinalReport(t *testing.T) {
	policy, cases := contract(t)
	inv := inventory(cases[0])
	config := scoring.Default()
	ref := inv.Resources[0].Resource
	ref.ContainerName = "web"
	ref.ContainerType = "container"
	inv.Resources[0].Images = []model.ContainerImage{{Name: "web", ContainerType: "container", ImageRef: "example/web:v1"}}
	inv.Images = []model.ImageInventory{{ImageRef: "example/web:v1", Resources: []model.ResourceRef{ref}}}
	if err := apply(t, policy, inv, config); err != nil {
		t.Fatal(err)
	}
	result := report.Build(inv, []model.Finding{{ID: "CVE-2026-0001", ImageRef: "example/web:v1", Severity: "HIGH", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", AffectedResources: []model.ResourceRef{ref}}}, nil, report.Options{Scoring: config, MinEPSS: -1})
	if result.CloudPolicy == nil || len(result.CloudPolicy.Assignments) != 1 {
		t.Fatal("final JSON lost cloud policy provenance")
	}
	if len(result.Findings) != 1 || len(result.Findings[0].Affected) != 1 {
		t.Fatal("finding-to-container association lost")
	}
	affected := result.Findings[0].Affected[0]
	if affected.Pain.SecurityImpactProfile != cases[0].Profile || affected.Remediation.Class != "D" {
		t.Fatalf("wrong final assignment: %#v", affected)
	}
	if !strings.HasPrefix(affected.Pain.SecurityImpactProfileSource, "cloudPolicy:") {
		t.Fatal("final report mislabeled policy as a resource tag")
	}
}

func TestWrongScopeIsAnError(t *testing.T) {
	policy, cases := contract(t)
	inv := inventory(cases[0])
	inv.Cloud.AccountID = "999999999999"
	if err := apply(t, policy, inv, scoring.Default()); err == nil {
		t.Fatal("cross-account policy accepted")
	}
}

func TestApplicableNetworkRuleCannotSilentlyFallThrough(t *testing.T) {
	policy, cases := contract(t)
	policy = strings.Replace(policy, "    nameRules:", "    networkRules:\n      - network: vpc-*\n        securityImpactProfile: cr-l_ir-l_ar-l\n    nameRules:", 1)
	c := cases[0]
	c.ResourceName = "worker:1"
	if err := apply(t, policy, inventory(c), scoring.Default()); err == nil || !strings.Contains(err.Error(), "network facts") {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedBooleanIsRejected(t *testing.T) {
	policy, cases := contract(t)
	policy = strings.Replace(policy, `multiAgency: "false"`, `multiAgency: false`, 1)
	if err := apply(t, policy, inventory(cases[0]), scoring.Default()); err == nil {
		t.Fatal("unquoted boolean accepted")
	}
}

func TestBlankOverrideDoesNotFallThroughToLowerPriorityPolicy(t *testing.T) {
	policy, cases := contract(t)
	c := cases[0]
	c.Labels = map[string]string{"vdr.fedramp.io/security-impact-profile": ""}
	if err := apply(t, policy, inventory(c), scoring.Default()); err == nil {
		t.Fatal("blank explicit override silently fell through")
	}
}

func TestScopeReachabilityAttestationNeedsItsOwnJustification(t *testing.T) {
	policy, cases := contract(t)
	policy = strings.Replace(policy, `    account: "123456789012"`, `    account: "123456789012"`+"\n    internetReachable: \"false\"", 1)
	if err := apply(t, policy, inventory(cases[0]), scoring.Default()); err == nil {
		t.Fatal("unjustified scope reachability accepted")
	}
}

func TestLambdaCloudPolicyReachabilityPrecedenceEvidenceAndVersions(t *testing.T) {
	const (
		account = "123456789012"
		region  = "us-east-1"
		fnARN   = "arn:aws:lambda:us-east-1:123456789012:function:payments"
		v3ARN   = fnARN + ":3"
		image   = "123456789012.dkr.ecr.us-east-1.amazonaws.com/payments@sha256:aaa"
	)
	policy := `apiVersion: vdr.fedramp.io/v1alpha1
kind: CloudResourceScoringConfig
defaults:
  class: "D"
  multiAgency: "false"
  securityImpactProfile: cr-h_ir-m_ar-l
scopes:
  - provider: aws
    account: "123456789012"
    typeRules:
      - type: AWS::Lambda::Function
        securityImpactProfile: cr-m_ir-m_ar-m
        internetReachable: "false"
        internetReachableJustification: "internal VPC trigger only"
`
	applyWithExposures := func(t *testing.T, inv *model.Inventory, exposures map[model.ResourceRef]model.Exposure) {
		t.Helper()
		filename := filepath.Join(t.TempDir(), "vdr-cloud.yaml")
		if err := os.WriteFile(filename, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Apply(filename, inv, scoring.Default(), exposures); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	}

	t.Run("unjustified Lambda false tag deletes internetReachable provenance", func(t *testing.T) {
		ref := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: region, Name: "payments", UID: fnARN, CanonicalID: fnARN}
		cRef := ref
		cRef.ContainerName, cRef.ContainerType = "$LATEST", "container"
		inv := &model.Inventory{
			Cloud: model.NewCloudContext("aws", account, []string{region}),
			Resources: []model.ResourceInventory{{
				Resource: ref,
				Labels:   map[string]string{"vdr.fedramp.io/internet-reachable": "false"},
				Images:   []model.ContainerImage{{Name: "$LATEST", ContainerType: "container", ImageRef: image}},
			}},
			Images: []model.ImageInventory{{ImageRef: image, Resources: []model.ResourceRef{cRef}}},
		}
		exposures := map[model.ResourceRef]model.Exposure{
			cRef: {Provider: "aws-lambda", AssessmentStatus: "unassessed", Evidence: []string{"Lambda tag vdr.fedramp.io/internet-reachable=false has no justification"}},
		}
		applyWithExposures(t, inv, exposures)

		if _, ok := inv.Resources[0].ClassificationSources["internetReachable"]; ok {
			t.Fatalf("ClassificationSources unexpectedly recorded internetReachable: %v", inv.Resources[0].ClassificationSources)
		}
		if _, ok := inv.CloudPolicy.Assignments[0].Sources["internetReachable"]; ok {
			t.Fatalf("Assignment Sources unexpectedly recorded internetReachable: %v", inv.CloudPolicy.Assignments[0].Sources)
		}
		if exposures[cRef].AssessmentStatus != "unassessed" {
			t.Fatalf("exposure = %+v, want unassessed", exposures[cRef])
		}
	})

	t.Run("observed public route takes precedence, clears source, and disambiguates versions", func(t *testing.T) {
		latestRef := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: region, Name: "payments", UID: fnARN, CanonicalID: fnARN}
		latestCRef := latestRef
		latestCRef.ContainerName, latestCRef.ContainerType = "$LATEST", "container"

		v3Ref := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: region, Name: "payments", UID: fnARN, CanonicalID: v3ARN}
		v3CRef := v3Ref
		v3CRef.ContainerName, v3CRef.ContainerType = "3", "container"

		inv := &model.Inventory{
			Cloud: model.NewCloudContext("aws", account, []string{region}),
			Resources: []model.ResourceInventory{
				{
					Resource: latestRef,
					Images:   []model.ContainerImage{{Name: "$LATEST", ContainerType: "container", ImageRef: image}},
				},
				{
					Resource: v3Ref,
					Images:   []model.ContainerImage{{Name: "3", ContainerType: "container", ImageRef: image}},
				},
			},
			Images: []model.ImageInventory{{ImageRef: image, Resources: []model.ResourceRef{latestCRef, v3CRef}}},
		}
		exposures := map[model.ResourceRef]model.Exposure{
			latestCRef: {
				Provider:         "aws-lambda",
				AssessmentStatus: "unassessed",
				Evidence:         []string{"No supported public API Gateway route, Function URL, or Lambda reachability tag"},
			},
			v3CRef: {
				Provider:           "aws-lambda",
				InternetAccessible: true,
				AssessmentStatus:   "assessed",
				AssessmentBasis:    "observed",
				Evidence:           []string{"public API Gateway route POST /pay"},
			},
		}
		applyWithExposures(t, inv, exposures)

		if len(inv.CloudPolicy.Assignments) != 2 {
			t.Fatalf("assignments = %+v, want 2 version entries", inv.CloudPolicy.Assignments)
		}
		if inv.CloudPolicy.Assignments[0].CanonicalID != fnARN || inv.CloudPolicy.Assignments[1].CanonicalID != v3ARN {
			t.Fatalf("canonicalIds = %q, %q", inv.CloudPolicy.Assignments[0].CanonicalID, inv.CloudPolicy.Assignments[1].CanonicalID)
		}
		// $LATEST was attested by cloud-policy and unassessed placeholder evidence was replaced.
		if inv.Resources[0].ClassificationSources["internetReachable"] != "cloudPolicy:scopes[0].typeRules[0]" {
			t.Fatalf("$LATEST ClassificationSources = %v", inv.Resources[0].ClassificationSources)
		}
		if inv.CloudPolicy.Assignments[0].Sources["internetReachable"] != "scopes[0].typeRules[0]" {
			t.Fatalf("$LATEST assignment sources = %v", inv.CloudPolicy.Assignments[0].Sources)
		}
		gotLatest := exposures[latestCRef]
		if gotLatest.InternetAccessible || gotLatest.AssessmentStatus != "assessed" || gotLatest.Provider != "cloud-policy" {
			t.Fatalf("$LATEST exposure = %+v", gotLatest)
		}
		for _, ev := range gotLatest.Evidence {
			if strings.Contains(ev, "No supported public API Gateway route") {
				t.Fatalf("$LATEST exposure kept stale unassessed evidence: %v", gotLatest.Evidence)
			}
		}
		// :3 had an observed public route -> policy skipped and source deleted.
		if _, ok := inv.Resources[1].ClassificationSources["internetReachable"]; ok {
			t.Fatalf(":3 ClassificationSources unexpectedly recorded internetReachable: %v", inv.Resources[1].ClassificationSources)
		}
		if _, ok := inv.CloudPolicy.Assignments[1].Sources["internetReachable"]; ok {
			t.Fatalf(":3 assignment sources unexpectedly recorded internetReachable: %v", inv.CloudPolicy.Assignments[1].Sources)
		}
		if gotV3 := exposures[v3CRef]; !gotV3.InternetAccessible || gotV3.AssessmentBasis != "observed" || gotV3.Provider != "aws-lambda" {
			t.Fatalf(":3 exposure mutated: %+v", gotV3)
		}
		if _, leaked := exposures[v3Ref]; leaked {
			t.Fatalf(":3 bare ref was spuriously attested: %+v", exposures[v3Ref])
		}
	})

	t.Run("underscore justification tag works and does not duplicate justification evidence", func(t *testing.T) {
		ref := model.ResourceRef{Provider: "aws-lambda", Kind: "Function", Region: region, Name: "payments", UID: fnARN, CanonicalID: fnARN}
		cRef := ref
		cRef.ContainerName, cRef.ContainerType = "$LATEST", "container"
		inv := &model.Inventory{
			Cloud: model.NewCloudContext("aws", account, []string{region}),
			Resources: []model.ResourceInventory{{
				Resource: ref,
				Labels: map[string]string{
					"vdr_fedramp_io_internet_reachable":               "false",
					"vdr_fedramp_io_internet_reachable_justification": "eventbridge only",
				},
				Images: []model.ContainerImage{{Name: "$LATEST", ContainerType: "container", ImageRef: image}},
			}},
			Images: []model.ImageInventory{{ImageRef: image, Resources: []model.ResourceRef{cRef}}},
		}
		exposures := map[model.ResourceRef]model.Exposure{
			cRef: {
				Provider:         "aws-lambda",
				AssessmentStatus: "assessed",
				AssessmentBasis:  "attested",
				Evidence:         []string{"declared by Lambda tag vdr.fedramp.io/internet-reachable=false", "justification: eventbridge only"},
			},
		}
		applyWithExposures(t, inv, exposures)

		if inv.Resources[0].ClassificationSources["internetReachable"] != "cloudPolicy:tag-override" {
			t.Fatalf("ClassificationSources = %v", inv.Resources[0].ClassificationSources)
		}
		got := exposures[cRef]
		if got.InternetAccessible || got.AssessmentStatus != "assessed" || got.Provider != "cloud-policy" {
			t.Fatalf("exposure = %+v", got)
		}
		justifications := 0
		for _, ev := range got.Evidence {
			if strings.HasPrefix(ev, "justification: ") {
				justifications++
			}
		}
		if justifications != 1 {
			t.Fatalf("expected exactly 1 justification entry, got %d in %v", justifications, got.Evidence)
		}
	})
}
