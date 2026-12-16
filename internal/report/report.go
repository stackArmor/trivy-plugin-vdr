package report

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/chainanalysis"
	"github.com/stackArmor/trivy-plugin-vdr/internal/chaincatalog"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scoring"
)

const (
	ViewFindings  = "findings"
	ViewResources = "resources"

	ReportSchemaVersion = "3"
)

type Options struct {
	GeneratedAt         time.Time
	ScannerVersion      string
	ScannerMetadata     *model.ScannerMetadata
	PluginVersion       string
	View                string
	MinSeverity         string
	MinEPSS             float64
	Warnings            []string
	ClassificationOnly  bool
	SuppressEnrichments bool
	// IncludeChainTaxonomy opts into the embedded CAPEC/ATT&CK projection and
	// same-resource transition analysis. It is disabled by default.
	IncludeChainTaxonomy bool
	// Dedupe merges findings that share the same vulnerability ID, package name,
	// and installed version across images and scan targets (findings view), and
	// collapses duplicate findings within each resource (resources view).
	Dedupe bool
	// Scoring is the FedRAMP PAIN rubric. When nil, the built-in default rubric
	// (scoring.Default) is used.
	Scoring *scoring.Config
	// ChainCatalog overrides the built-in generated CAPEC/ATT&CK catalog. Tests
	// and offline evaluators can supply a pinned fixture catalog.
	ChainCatalog *chaincatalog.Catalog
	// FailedImages lists the image refs Trivy failed to scan, for every scan
	// type. Feeds Summary.ImageScans.
	FailedImages []string
	// SkippedImages lists missing manifests referenced only by completed Jobs.
	SkippedImages []string
	// FailedImageScans and SkippedImageScans carry platform-scoped image scan
	// outcomes when an inventory scans the same image ref for multiple platforms.
	FailedImageScans  []model.FailedImageScan
	SkippedImageScans []model.FailedImageScan
	// ReachabilityOnly suppresses Summary.ImageScans because Trivy image scans
	// were skipped.
	ReachabilityOnly bool
}

func Build(inventory *model.Inventory, findings []model.Finding, exposures map[model.ResourceRef]model.Exposure, options Options) model.Report {
	if options.GeneratedAt.IsZero() {
		options.GeneratedAt = time.Now().UTC()
	}
	if options.View == "" {
		options.View = ViewFindings
	}
	sc := options.Scoring
	if sc == nil {
		sc = scoring.Default()
	}
	labelIndex := workloadLabelIndex(inventory)
	nsLabels := map[string]map[string]string{}
	if inventory != nil && inventory.Namespaces != nil {
		nsLabels = inventory.Namespaces
	}

	class := sc.Defaults.Class
	if class == "" {
		class = "B"
	}
	contextName, clusterName := "", ""
	var cloud *model.CloudContext
	if inventory != nil {
		contextName = inventory.ContextName
		clusterName = inventory.ClusterName
		cloud = inventory.Cloud
	}

	warnings := append([]string(nil), options.Warnings...)
	var catalog *chaincatalog.Catalog
	includeChainTaxonomy := options.IncludeChainTaxonomy && !options.SuppressEnrichments
	if includeChainTaxonomy {
		catalog = options.ChainCatalog
		if catalog == nil {
			var catalogErr error
			catalog, catalogErr = chaincatalog.Builtin()
			if catalogErr != nil {
				warnings = append(warnings, "chain taxonomy catalog unavailable: "+catalogErr.Error())
			}
		}
	}

	filtered := filterFindings(findings, options.MinSeverity, options.MinEPSS, options.SuppressEnrichments)
	for i := range filtered {
		if includeChainTaxonomy {
			filtered[i].ChainTaxonomy = chainanalysis.ClassifyTaxonomy(filtered[i], catalog)
		} else {
			// Do not leak taxonomy attached by an upstream caller when this report
			// did not explicitly opt into CAPEC/ATT&CK enrichment.
			filtered[i].ChainTaxonomy = nil
		}
	}
	active, suppressed := partitionFindings(filtered)
	resourceReports := buildResourceReports(inventory, active, exposures, sc, labelIndex, nsLabels, options.ClassificationOnly, options.Dedupe)
	if options.Dedupe {
		// The resources view deduplicates per resource inside buildResourceReports
		// (a merged survivor carries a single image's scalar fields, which would be
		// wrong on other images' resources). The global merge below feeds the
		// summary, the findings view, and the suppressed list.
		active = dedupeFindings(active)
		suppressed = dedupeFindings(suppressed)
	}
	transitions := chainanalysis.FindReportTransitions(active, resourceReports, catalog)
	summary := buildSummary(inventory, active, resourceReports)
	if !options.ReachabilityOnly {
		summary.ImageScans = buildImageScanSummary(inventory, summary.Images, options.FailedImages, options.SkippedImages, options.FailedImageScans, options.SkippedImageScans)
	}
	chainanalysis.AddTransitionSummary(summary.ChainTaxonomy, transitions)
	report := model.Report{
		ReportSchemaVersion: ReportSchemaVersion,
		GeneratedAt:         options.GeneratedAt,
		ScannerVersion:      options.ScannerVersion,
		ScannerMetadata:     options.ScannerMetadata,
		PluginVersion:       options.PluginVersion,
		ChainCatalog:        chainanalysis.CatalogMetadata(catalog),
		ContextName:         contextName,
		ClusterName:         clusterName,
		Cloud:               cloud,
		Class:               class,
		Summary:             summary,
		CAPECTransitions:    transitions,
		SuppressedFindings:  suppressedWithWouldHaveBeen(suppressed, exposures, sc, labelIndex, nsLabels, options.ClassificationOnly),
		Warnings:            warnings,
		ClassificationOnly:  options.ClassificationOnly,
	}
	if inventory != nil {
		report.CloudPolicy = inventory.CloudPolicy
	}
	if options.View == ViewResources {
		report.Resources = resourceReports
		return report
	}

	report.Findings = findingsWithBestExposure(active, exposures, sc, labelIndex, nsLabels, options.ClassificationOnly)
	// The findings view flattens the per-asset exposure map through bestExposure,
	// which is correct for a finding but describes no individual workload. Publish
	// the unflattened per-asset facts alongside it so a consumer can attribute
	// exposure to the workload it was actually assessed for, instead of borrowing
	// the most-exposed sibling in the same finding.
	report.Assets = assetFacts(resourceReports)
	return report
}

// assetFacts projects resource reports down to their per-asset facts, dropping
// each report's findings so the findings view does not carry the entire findings
// payload a second time.
func assetFacts(reports []model.ResourceReport) []model.AssetFacts {
	if len(reports) == 0 {
		return nil
	}
	facts := make([]model.AssetFacts, 0, len(reports))
	for i := range reports {
		report := reports[i]
		facts = append(facts, model.AssetFacts{
			Resource:         report.Resource,
			Cloud:            report.Cloud,
			Images:           report.Images,
			Exposure:         report.Exposure,
			Runtime:          report.Runtime,
			ProviderMetadata: report.ProviderMetadata,
			Classification:   report.Classification,
			Labels:           report.Labels,
			Posture:          report.Posture,
		})
	}
	return facts
}

func partitionFindings(findings []model.Finding) ([]model.Finding, []model.Finding) {
	var active []model.Finding
	var suppressed []model.Finding
	for _, finding := range findings {
		if finding.Suppressed {
			suppressed = append(suppressed, finding)
			continue
		}
		active = append(active, finding)
	}
	return active, suppressed
}

// workloadLabelIndex maps a workload identity (namespace/kind/name) to its merged
// labels, so PAIN scoring can resolve an asset's security-impact profile from the labels of the
// workload that owns an affected (container-level) resource reference.
func workloadLabelIndex(inventory *model.Inventory) map[string]map[string]string {
	index := map[string]map[string]string{}
	if inventory == nil {
		return index
	}
	for _, r := range inventory.Resources {
		index[workloadLabelKey(r.Resource)] = r.Labels
		index["policy\x00"+workloadLabelKey(r.Resource)] = r.ClassificationSources
		for _, image := range r.Images {
			ref := r.Resource
			ref.ContainerName = image.Name
			ref.ContainerType = image.ContainerType
			index[containerImageKey(ref)] = map[string]string{containerImageField: image.ImageRef}
		}
	}
	return index
}

// containerImageKey indexes the image a container runs in the same map as the
// workload labels. The "image" prefix cannot collide with a workload key, which
// always starts with the provider.
func containerImageKey(ref model.ResourceRef) string {
	return strings.Join([]string{"image", ref.Provider, ref.Project, ref.Region, ref.Namespace, ref.Kind, ref.Name, ref.ContainerType, ref.ContainerName}, "\x00")
}

const containerImageField = "imageRef"

// assetImageRepository returns the repository basename of the image this
// resource's container runs, falling back to the finding's image. A
// deduplicated finding may name another image as its survivor, so the
// inventory's own image wins.
func assetImageRepository(idx map[string]map[string]string, ref model.ResourceRef, finding model.Finding) string {
	if image := idx[containerImageKey(ref)][containerImageField]; image != "" {
		return scoring.ImageRepositoryBasename(image)
	}
	return scoring.ImageRepositoryBasename(finding.ImageRef)
}

func workloadLabelKey(ref model.ResourceRef) string {
	return strings.Join([]string{ref.Provider, ref.Project, ref.Region, ref.Namespace, ref.Kind, ref.Name}, "\x00")
}

// scoreAsset computes the PAIN and FedRAMP remediation deadline for a finding on
// a specific resource, given that resource's internet reachability.
func scoreAsset(sc *scoring.Config, idx, nsLabels map[string]map[string]string, ref model.ResourceRef, finding model.Finding, internetReachable bool) (*model.Pain, *model.Remediation) {
	res := sc.Score(scoring.Input{
		ClassificationSources: idx["policy\x00"+workloadLabelKey(ref)],
		Provider:              ref.Provider,
		CVSSVector:            finding.CVSSVector,
		Severity:              finding.Severity,
		Namespace:             ref.Namespace,
		WorkloadName:          ref.Name,
		WorkloadKind:          ref.Kind,
		ImageRepository:       assetImageRepository(idx, ref, finding),
		Labels:                idx[workloadLabelKey(ref)],
		NamespaceLabels:       namespaceLabelsForRef(nsLabels, ref),
		TechnicalImpact:       technicalImpactOf(finding.Vulnrichment),
		EPSS:                  epssScore(finding.EPSS),
		Exploitation:          exploitationOf(finding.Vulnrichment),
		InternetReachable:     internetReachable,
	})
	pain := &model.Pain{
		Tier:                              res.Tier,
		Word:                              res.Word,
		Severity:                          res.Severity,
		SecurityImpactProfile:             res.SecurityImpactProfile,
		SecurityImpactProfileSource:       res.SecurityImpactProfileSource,
		SecurityImpactProfileRequirements: res.SecurityImpactProfileRequirements,
		SecurityRequirementsCeiling:       res.SecurityRequirementsCeiling,
		SecurityRequirementsCeilingSource: res.SecurityRequirementsCeilingSource,
		Recalculated:                      res.Recalculated,
		SeveritySource:                    res.SeveritySource,
		CR:                                res.CR,
		IR:                                res.IR,
		AR:                                res.AR,
		MultiAgency:                       res.MultiAgency,
		MultiAgencySource:                 res.MultiAgencySource,
	}
	rem := &model.Remediation{
		Class:        res.Class,
		ClassSource:  res.ClassSource,
		Column:       res.Column,
		LEV:          res.LEV,
		IRV:          res.IRV,
		DeadlineDays: res.DeadlineDays,
		Deadline:     res.RemediationLabel,
	}
	return pain, rem
}

func namespaceLabelsForRef(nsLabels map[string]map[string]string, ref model.ResourceRef) map[string]string {
	if ref.Provider == "gcp-cloud-run" && ref.Project != "" {
		if labels := nsLabels["cloudrun/"+ref.Project]; len(labels) > 0 {
			return labels
		}
	}
	return nsLabels[ref.Namespace]
}

func epssScore(e *model.EPSS) float64 {
	if e == nil {
		return -1
	}
	return e.Score
}

func exploitationOf(v *model.Vulnrichment) string {
	if v == nil {
		return ""
	}
	return v.Exploitation
}

func technicalImpactOf(v *model.Vulnrichment) string {
	if v == nil {
		return ""
	}
	return v.TechnicalImpact
}

func internetReachable(exposure *model.Exposure) bool {
	return exposure != nil && exposure.InternetAccessible
}

func RenderJSON(w io.Writer, report model.Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func RenderTable(w io.Writer, report model.Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if report.ClassificationOnly {
		return renderClassificationOnlyTable(tw, report)
	}
	if len(report.Resources) > 0 {
		if _, err := fmt.Fprintln(tw, "NAMESPACE\tRESOURCE\tCONTAINER\tIMAGE\tEXPOSED\tPAIN\tREMEDIATION\tFINDINGS"); err != nil {
			return err
		}
		for _, resource := range report.Resources {
			if _, err := fmt.Fprintf(tw, "%s\t%s/%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
				resourceScope(resource.Resource),
				resource.Resource.Kind,
				resource.Resource.Name,
				resource.Resource.ContainerName,
				formatResourceImages(resource.Images),
				formatExposure(resource.Exposure),
				worstPainTier(resource.Findings),
				soonestRemediation(resource.Findings),
				len(resource.Findings),
			); err != nil {
				return err
			}
		}
		if err := renderSuppressedTable(tw, report.SuppressedFindings); err != nil {
			return err
		}
		return tw.Flush()
	}
	if _, err := fmt.Fprintln(tw, "ID\tPACKAGE\tSEVERITY\tSTATUS\tPAIN\tREMEDIATION\tEPSS\tAUTOMATABLE\tEXPLOITATION\tTECHNICAL IMPACT\tCWE\tIMAGE\tAFFECTED"); err != nil {
		return err
	}
	for _, finding := range report.Findings {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			finding.ID,
			formatPackage(finding),
			finding.Severity,
			finding.Status,
			formatPain(finding.Pain),
			formatRemediation(finding.Remediation),
			formatEPSS(finding.EPSS),
			vulnrichmentValue(finding.Vulnrichment, "automatable"),
			vulnrichmentValue(finding.Vulnrichment, "exploitation"),
			vulnrichmentValue(finding.Vulnrichment, "technicalImpact"),
			formatCWEs(finding.CWEs),
			findingImage(finding),
			formatAffectedResources(finding.AffectedResources),
		); err != nil {
			return err
		}
	}
	if err := renderSuppressedTable(tw, report.SuppressedFindings); err != nil {
		return err
	}
	return tw.Flush()
}

func renderClassificationOnlyTable(tw *tabwriter.Writer, report model.Report) error {
	if len(report.Resources) > 0 {
		if _, err := fmt.Fprintln(tw, "NAMESPACE\tRESOURCE\tCONTAINER\tCLASS\tSECURITY-IMPACT PROFILE\tIMAGE\tEXPOSED\tFINDINGS"); err != nil {
			return err
		}
		for _, resource := range report.Resources {
			if _, err := fmt.Fprintf(tw, "%s\t%s/%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
				resourceScope(resource.Resource),
				resource.Resource.Kind,
				resource.Resource.Name,
				resource.Resource.ContainerName,
				classificationClass(resource.Classification),
				classificationArchetype(resource.Classification),
				formatResourceImages(resource.Images),
				formatExposure(resource.Exposure),
				len(resource.Findings),
			); err != nil {
				return err
			}
		}
		return tw.Flush()
	}
	if _, err := fmt.Fprintln(tw, "ID\tPACKAGE\tSEVERITY\tSTATUS\tCLASS\tSECURITY-IMPACT PROFILE\tIMAGE\tEXPOSED\tAFFECTED"); err != nil {
		return err
	}
	for _, finding := range report.Findings {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			finding.ID,
			formatPackage(finding),
			finding.Severity,
			finding.Status,
			formatAffectedClasses(finding.Affected),
			formatAffectedArchetypes(finding.Affected),
			findingImage(finding),
			formatExposure(finding.Exposure),
			formatAffectedResources(finding.AffectedResources),
		); err != nil {
			return err
		}
	}
	if len(report.SuppressedFindings) > 0 {
		if _, err := fmt.Fprintln(tw, "\nSUPPRESSED FINDINGS"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(tw, "ID\tSEVERITY\tVEX STATUS\tJUSTIFICATION\tCLASS\tSECURITY-IMPACT PROFILE\tIMAGE\tEXPOSED\tAFFECTED"); err != nil {
			return err
		}
		for _, finding := range report.SuppressedFindings {
			if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				finding.ID,
				finding.Severity,
				suppressionStatus(finding.Suppression),
				suppressionJustification(finding.Suppression),
				formatAffectedClasses(finding.Affected),
				formatAffectedArchetypes(finding.Affected),
				findingImage(finding),
				formatExposure(finding.Exposure),
				formatAffectedResources(finding.AffectedResources),
			); err != nil {
				return err
			}
		}
	}
	return tw.Flush()
}

// findingImage renders the image column for a finding: all merged images when
// deduplication combined records from more than one, else the single image ref.
func findingImage(finding model.Finding) string {
	if len(finding.ImageRefs) > 0 {
		return strings.Join(finding.ImageRefs, ",")
	}
	return finding.ImageRef
}

// formatPackage renders the vulnerable package as "name installed → fixed", using
// "no fix" when no fixed version is available. Returns "" when the package is unknown.
func formatPackage(finding model.Finding) string {
	if finding.PackageName == "" {
		return ""
	}
	out := finding.PackageName
	if finding.InstalledVersion != "" {
		out += " " + finding.InstalledVersion
	}
	if finding.InstalledVersion != "" || finding.FixedVersion != "" {
		fixed := finding.FixedVersion
		if fixed == "" {
			fixed = "no fix"
		}
		out += " → " + fixed
	}
	return out
}

func renderSuppressedTable(w io.Writer, findings []model.Finding) error {
	if len(findings) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(w, "\nSUPPRESSED FINDINGS"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "ID\tSEVERITY\tVEX STATUS\tJUSTIFICATION\tWOULD-HAVE-BEEN PAIN\tWOULD-HAVE-BEEN REMEDIATION\tIMAGE\tAFFECTED"); err != nil {
		return err
	}
	for _, finding := range findings {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			finding.ID,
			finding.Severity,
			suppressionStatus(finding.Suppression),
			suppressionJustification(finding.Suppression),
			formatPain(finding.WouldHaveBeenPain),
			formatRemediation(finding.WouldHaveBeenRemediation),
			findingImage(finding),
			formatAffectedResources(finding.AffectedResources),
		); err != nil {
			return err
		}
	}
	return nil
}

func filterFindings(findings []model.Finding, minSeverity string, minEPSS float64, suppressEnrichments bool) []model.Finding {
	var filtered []model.Finding
	for _, finding := range findings {
		if !severityAtLeast(finding.Severity, minSeverity) {
			continue
		}
		if minEPSS >= 0 {
			if finding.EPSS == nil || finding.EPSS.Score < minEPSS {
				continue
			}
		}
		clone := cloneFinding(finding)
		if suppressEnrichments {
			stripEnrichmentFields(&clone)
		}
		filtered = append(filtered, clone)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].ID != filtered[j].ID {
			return filtered[i].ID < filtered[j].ID
		}
		if filtered[i].ImageRef != filtered[j].ImageRef {
			return filtered[i].ImageRef < filtered[j].ImageRef
		}
		return filtered[i].PackageName < filtered[j].PackageName
	})
	return filtered
}

func buildResourceReports(inventory *model.Inventory, findings []model.Finding, exposures map[model.ResourceRef]model.Exposure, sc *scoring.Config, idx, nsLabels map[string]map[string]string, classificationOnly, dedupe bool) []model.ResourceReport {
	if inventory == nil {
		return nil
	}
	reports := map[model.ResourceRef]*model.ResourceReport{}
	for ref, inv := range indexContainerInventory(inventory) {
		report := &model.ResourceReport{
			Resource:         ref,
			Cloud:            inventory.Cloud.ForResource(ref),
			Images:           append([]model.ContainerImage(nil), inv.images...),
			Labels:           copyStringMap(inv.labels),
			ProviderMetadata: copyStringMap(inv.providerMetadata),
			Runtime:          cloneRuntimeMetadata(inv.runtime),
			Posture:          inv.posture,
		}
		if classificationOnly {
			report.Classification = classifyAsset(sc, idx, nsLabels, ref)
		}
		if exposure, ok := exposures[ref]; ok {
			value := exposure
			report.Exposure = &value
		}
		reports[ref] = report
	}
	var seen map[model.ResourceRef]map[dedupeKey]int
	if dedupe {
		seen = map[model.ResourceRef]map[dedupeKey]int{}
	}
	for _, finding := range findings {
		for _, ref := range finding.AffectedResources {
			if dedupe {
				// Duplicates within one resource always share the same image, so the
				// first occurrence (input is sorted) is representative.
				keys := seen[ref]
				if keys == nil {
					keys = map[dedupeKey]int{}
					seen[ref] = keys
				}
				key := findingDedupeKey(finding)
				if at, dup := keys[key]; dup {
					if report := reports[ref]; report != nil && at < len(report.Findings) {
						report.Findings[at].CVSS = mergeCVSS(report.Findings[at].CVSS, finding.CVSS)
					}
					continue
				}
			}
			report := reports[ref]
			if report == nil {
				report = &model.ResourceReport{Resource: ref, Cloud: inventory.Cloud.ForResource(ref)}
				if exposure, ok := exposures[ref]; ok {
					value := exposure
					report.Exposure = &value
				}
				if classificationOnly {
					report.Classification = classifyAsset(sc, idx, nsLabels, ref)
				}
				reports[ref] = report
			}
			scoped := cloneFinding(finding)
			scoped.AffectedResources = []model.ResourceRef{ref}
			scoped.Affected = []model.Affected{{Resource: ref}}
			if exposure, ok := exposures[ref]; ok {
				value := exposure
				scoped.Exposure = &value
				scoped.Affected[0].Exposure = &value
			}
			assetInternetAccessible := internetReachable(scoped.Exposure)
			pain, rem := scoreAsset(sc, idx, nsLabels, ref, finding, assetInternetAccessible)
			if classificationOnly {
				scoped.Affected[0].Classification = classificationFromScore(pain, rem)
			} else {
				scoped.Pain = pain
				scoped.Remediation = rem
				scoped.Affected[0].Pain = pain
				scoped.Affected[0].Remediation = rem
			}
			report.Findings = append(report.Findings, scoped)
			if dedupe {
				seen[ref][findingDedupeKey(finding)] = len(report.Findings) - 1
			}
		}
	}

	keys := make([]model.ResourceRef, 0, len(reports))
	for ref := range reports {
		keys = append(keys, ref)
	}
	sort.Slice(keys, func(i, j int) bool {
		return resourceSortKey(keys[i]) < resourceSortKey(keys[j])
	})
	result := make([]model.ResourceReport, 0, len(keys))
	for _, key := range keys {
		result = append(result, *reports[key])
	}
	return result
}

type containerInventory struct {
	images           []model.ContainerImage
	labels           map[string]string
	providerMetadata map[string]string
	runtime          *model.RuntimeMetadata
	posture          *model.WorkloadPosture
}

func indexContainerInventory(inventory *model.Inventory) map[model.ResourceRef]containerInventory {
	index := map[model.ResourceRef]containerInventory{}
	for _, resource := range inventory.Resources {
		for _, image := range resource.Images {
			ref := resource.Resource
			ref.ContainerName = image.Name
			ref.ContainerType = image.ContainerType
			ref.RestartPolicy = image.RestartPolicy
			index[ref] = containerInventory{
				images:           []model.ContainerImage{image},
				labels:           copyStringMap(resource.Labels),
				providerMetadata: copyStringMap(resource.ProviderMetadata),
				runtime:          cloneRuntimeMetadata(resource.Runtime),
				posture:          resource.Posture,
			}
		}
	}
	return index
}

func cloneRuntimeMetadata(in *model.RuntimeMetadata) *model.RuntimeMetadata {
	if in == nil {
		return nil
	}
	out := *in
	out.Evidence = append([]string(nil), in.Evidence...)
	return &out
}

func buildSummary(inventory *model.Inventory, findings []model.Finding, resources []model.ResourceReport) model.Summary {
	summary := model.Summary{BySeverity: map[string]int{}}
	if inventory != nil {
		summary.Resources = len(inventory.Resources)
		summary.Images = len(inventory.Images)
		namespaces := map[string]struct{}{}
		if inventory.ContextName != "" {
			summary.Contexts = 1
		}
		for _, resource := range inventory.Resources {
			if resource.Resource.Namespace != "" {
				namespaces[resource.Resource.Namespace] = struct{}{}
			}
		}
		summary.Namespaces = len(namespaces)
	}
	summary.Findings = len(findings)
	for _, finding := range findings {
		summary.BySeverity[finding.Severity]++
		if len(finding.CWEs) > 0 {
			summary.FindingsWithSpecificCWE++
		}
	}
	summary.ChainTaxonomy = chainanalysis.SummarizeTaxonomy(findings)
	for _, resource := range resources {
		if resource.Exposure != nil && resource.Exposure.InternetAccessible {
			summary.InternetAccessible++
		}
	}
	return summary
}

// buildImageScanSummary reports Trivy's scan outcome across the inventory's
// images. It returns nil when there is nothing to report (no images and no
// failures), so an image-less scan (e.g. classification-only Kubernetes
// compliance runs) does not emit a misleading zero-image summary.
func buildImageScanSummary(inventory *model.Inventory, total int, failedImages, skippedImages []string, failedScans, skippedScans []model.FailedImageScan) *model.ImageScanSummary {
	failedInputs := mergeImageScanOutcomes(failedImages, failedScans)
	skippedInputs := mergeImageScanOutcomes(skippedImages, skippedScans)
	if total == 0 && len(failedInputs) == 0 && len(skippedInputs) == 0 {
		return nil
	}
	byKey, byRef := indexImageResources(inventory)
	resolveResources := func(entry model.FailedImageScan) []string {
		if len(entry.AffectedResources) > 0 {
			return append([]string(nil), entry.AffectedResources...)
		}
		refs := byKey[imageResourceKey{imageRef: entry.ImageRef, platform: entry.Platform}]
		if len(refs) == 0 && entry.Platform == "" {
			refs = byRef[entry.ImageRef]
		}
		return dottedResourceLabels(refs)
	}
	failed := make([]model.FailedImageScan, 0, len(failedInputs))
	for _, entry := range failedInputs {
		failed = append(failed, model.FailedImageScan{
			ImageRef:          entry.ImageRef,
			Platform:          entry.Platform,
			AffectedResources: resolveResources(entry),
		})
	}
	var skipped []model.FailedImageScan
	for _, entry := range skippedInputs {
		skipped = append(skipped, model.FailedImageScan{
			ImageRef:          entry.ImageRef,
			Platform:          entry.Platform,
			AffectedResources: resolveResources(entry),
		})
	}
	succeeded := total - len(failed) - len(skipped)
	var percent float64
	if total > 0 {
		percent = math.Round(float64(succeeded)/float64(total)*10000) / 100
	}
	return &model.ImageScanSummary{
		Total:            total,
		Succeeded:        succeeded,
		Failed:           len(failed),
		SucceededPercent: percent,
		FailedImages:     failed,
		Skipped:          len(skipped),
		SkippedImages:    skipped,
	}
}

func mergeImageScanOutcomes(refs []string, scans []model.FailedImageScan) []model.FailedImageScan {
	merged := make([]model.FailedImageScan, 0, len(refs)+len(scans))
	for _, ref := range refs {
		merged = append(merged, model.FailedImageScan{ImageRef: ref})
	}
	merged = append(merged, scans...)
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].ImageRef != merged[j].ImageRef {
			return merged[i].ImageRef < merged[j].ImageRef
		}
		return merged[i].Platform < merged[j].Platform
	})
	return merged
}

type imageResourceKey struct {
	imageRef string
	platform string
}

// indexImageResources maps each inventory (imageRef, platform) pair — and each
// imageRef across all platforms — to the resources that reference it.
func indexImageResources(inventory *model.Inventory) (map[imageResourceKey][]model.ResourceRef, map[string][]model.ResourceRef) {
	byKey := map[imageResourceKey][]model.ResourceRef{}
	byRef := map[string][]model.ResourceRef{}
	if inventory == nil {
		return byKey, byRef
	}
	for _, image := range inventory.Images {
		key := imageResourceKey{imageRef: image.ImageRef, platform: image.Platform}
		byKey[key] = append(byKey[key], image.Resources...)
		byRef[image.ImageRef] = append(byRef[image.ImageRef], image.Resources...)
	}
	return byKey, byRef
}

// dottedResourceLabels renders each resource as
// "namespace.resourceType.name.containerType.name", substituting the
// project/region scope for namespace on non-Kubernetes resources. Lambda
// uses the version ARN identity expected by the TSW importer.
func dottedResourceLabels(refs []model.ResourceRef) []string {
	if len(refs) == 0 {
		return nil
	}
	values := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref.Provider == "aws-lambda" && ref.CanonicalID != "" {
			values = append(values, "lambda:"+ref.CanonicalID)
			continue
		}
		parts := []string{resourceScope(ref), ref.Kind, ref.Name}
		if ref.ContainerType != "" || ref.ContainerName != "" {
			parts = append(parts, ref.ContainerType, ref.ContainerName)
		}
		values = append(values, strings.Join(parts, "."))
	}
	sort.Strings(values)
	return values
}

func findingsWithBestExposure(findings []model.Finding, exposures map[model.ResourceRef]model.Exposure, sc *scoring.Config, idx, nsLabels map[string]map[string]string, classificationOnly bool) []model.Finding {
	enriched := make([]model.Finding, len(findings))
	for i, finding := range findings {
		enriched[i] = cloneFinding(finding)
		enriched[i].Affected = affectedDetails(finding, exposures, sc, idx, nsLabels, classificationOnly)
		if exposure, ok := bestExposure(finding.AffectedResources, exposures); ok {
			enriched[i].Exposure = &exposure
		}
		if !classificationOnly {
			pain, rem := worstAsset(enriched[i].Affected)
			enriched[i].Pain = pain
			enriched[i].Remediation = rem
		}
	}
	return enriched
}

func suppressedWithWouldHaveBeen(findings []model.Finding, exposures map[model.ResourceRef]model.Exposure, sc *scoring.Config, idx, nsLabels map[string]map[string]string, classificationOnly bool) []model.Finding {
	enriched := make([]model.Finding, len(findings))
	for i, finding := range findings {
		enriched[i] = cloneFinding(finding)
		enriched[i].Affected = affectedDetails(finding, exposures, sc, idx, nsLabels, classificationOnly)
		if exposure, ok := bestExposure(finding.AffectedResources, exposures); ok {
			enriched[i].Exposure = &exposure
		}
		if !classificationOnly {
			pain, rem := worstAsset(enriched[i].Affected)
			enriched[i].WouldHaveBeenPain = pain
			enriched[i].WouldHaveBeenRemediation = rem
		}
		enriched[i].Pain = nil
		enriched[i].Remediation = nil
		for j := range enriched[i].Affected {
			enriched[i].Affected[j].Pain = nil
			enriched[i].Affected[j].Remediation = nil
		}
	}
	return enriched
}

func affectedDetails(finding model.Finding, exposures map[model.ResourceRef]model.Exposure, sc *scoring.Config, idx, nsLabels map[string]map[string]string, classificationOnly bool) []model.Affected {
	details := make([]model.Affected, 0, len(finding.AffectedResources))
	for _, ref := range finding.AffectedResources {
		detail := model.Affected{Resource: ref}
		if exposure, ok := exposures[ref]; ok {
			value := exposure
			detail.Exposure = &value
		}
		assetInternetAccessible := internetReachable(detail.Exposure)
		pain, rem := scoreAsset(sc, idx, nsLabels, ref, finding, assetInternetAccessible)
		if classificationOnly {
			detail.Classification = classificationFromScore(pain, rem)
		} else {
			detail.Pain, detail.Remediation = pain, rem
		}
		details = append(details, detail)
	}
	return details
}

func classificationFromScore(pain *model.Pain, remediation *model.Remediation) *model.AssetClassification {
	classification := &model.AssetClassification{}
	if remediation != nil {
		classification.Class = remediation.Class
		classification.ClassSource = remediation.ClassSource
	}
	if pain != nil {
		classification.SecurityImpactProfile = pain.SecurityImpactProfile
		classification.SecurityImpactProfileSource = pain.SecurityImpactProfileSource
		classification.SecurityImpactProfileRequirements = pain.SecurityImpactProfileRequirements
		classification.SecurityRequirementsCeiling = pain.SecurityRequirementsCeiling
		classification.SecurityRequirementsCeilingSource = pain.SecurityRequirementsCeilingSource
		classification.Recalculated = pain.Recalculated
	}
	if classification.Class == "" &&
		classification.SecurityImpactProfile == "" &&
		classification.SecurityImpactProfileSource == "" &&
		classification.SecurityRequirementsCeiling == "" {
		return nil
	}
	return classification
}

func classificationClass(classification *model.AssetClassification) string {
	if classification == nil {
		return ""
	}
	return classification.Class
}

func classificationArchetype(classification *model.AssetClassification) string {
	if classification == nil {
		return ""
	}
	if classification.SecurityImpactProfileSource == "" {
		return classification.SecurityImpactProfile
	}
	return fmt.Sprintf("%s (%s)", classification.SecurityImpactProfile, classification.SecurityImpactProfileSource)
}

func formatAffectedClasses(affected []model.Affected) string {
	values := make([]string, 0, len(affected))
	seen := map[string]struct{}{}
	for _, item := range affected {
		value := classificationClass(item.Classification)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func formatAffectedArchetypes(affected []model.Affected) string {
	values := make([]string, 0, len(affected))
	seen := map[string]struct{}{}
	for _, item := range affected {
		value := classificationArchetype(item.Classification)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func classifyAsset(sc *scoring.Config, idx, nsLabels map[string]map[string]string, ref model.ResourceRef) *model.AssetClassification {
	pain, rem := scoreAsset(sc, idx, nsLabels, ref, model.Finding{}, false)
	return classificationFromScore(pain, rem)
}

func stripEnrichmentFields(finding *model.Finding) {
	finding.EPSS = nil
	finding.Vulnrichment = nil
	finding.CWEs = nil
	finding.ChainTaxonomy = nil
}

// worstAsset returns the PAIN and remediation of the most urgent affected
// resource: the one with the shortest FedRAMP deadline (a missing deadline ranks
// last), breaking ties by highest PAIN rank. Pain and remediation are taken from
// the same affected entry so they stay consistent.
func worstAsset(affected []model.Affected) (*model.Pain, *model.Remediation) {
	worst := -1
	for i := range affected {
		if affected[i].Pain == nil {
			continue
		}
		if worst < 0 || moreUrgent(affected[i], affected[worst]) {
			worst = i
		}
	}
	if worst < 0 {
		return nil, nil
	}
	var pain *model.Pain
	if affected[worst].Pain != nil {
		p := *affected[worst].Pain
		pain = &p
	}
	var rem *model.Remediation
	if affected[worst].Remediation != nil {
		r := *affected[worst].Remediation
		rem = &r
	}
	return pain, rem
}

func moreUrgent(a, b model.Affected) bool {
	da, db := deadlineKey(a.Remediation), deadlineKey(b.Remediation)
	if da != db {
		return da < db
	}
	return painRank(a.Pain) > painRank(b.Pain)
}

// deadlineKey returns the remediation deadline in days, mapping "no deadline" to
// +Inf so it sorts as least urgent.
func deadlineKey(r *model.Remediation) float64 {
	if r == nil || r.DeadlineDays < 0 {
		return math.Inf(1)
	}
	return r.DeadlineDays
}

func painRank(p *model.Pain) int {
	if p == nil {
		return 0
	}
	return scoring.Rank(p.Tier)
}

func bestExposure(resources []model.ResourceRef, exposures map[model.ResourceRef]model.Exposure) (model.Exposure, bool) {
	var protected *model.Exposure
	for _, ref := range resources {
		exposure, ok := exposures[ref]
		if !ok {
			continue
		}
		if exposure.InternetAccessible {
			return exposure, true
		}
		if protected == nil && exposure.Protection != nil {
			value := exposure
			protected = &value
		}
	}
	if protected != nil {
		return *protected, true
	}
	return model.Exposure{}, false
}

func cloneFinding(finding model.Finding) model.Finding {
	clone := finding
	clone.VendorSeverity = copyStringMap(finding.VendorSeverity)
	clone.CVSS = copyCVSSMap(finding.CVSS)
	clone.ImageRefs = append([]string(nil), finding.ImageRefs...)
	clone.VendorIDs = append([]string(nil), finding.VendorIDs...)
	clone.References = append([]string(nil), finding.References...)
	clone.CWEs = append([]string(nil), finding.CWEs...)
	clone.AffectedResources = append([]model.ResourceRef(nil), finding.AffectedResources...)
	clone.Affected = cloneAffected(finding.Affected)
	if finding.DataSource != nil {
		value := *finding.DataSource
		clone.DataSource = &value
	}
	if finding.PublishedDate != nil {
		value := *finding.PublishedDate
		clone.PublishedDate = &value
	}
	if finding.LastModifiedDate != nil {
		value := *finding.LastModifiedDate
		clone.LastModifiedDate = &value
	}
	if finding.EPSS != nil {
		value := *finding.EPSS
		clone.EPSS = &value
	}
	if finding.Vulnrichment != nil {
		value := *finding.Vulnrichment
		clone.Vulnrichment = &value
	}
	if finding.ChainTaxonomy != nil {
		clone.ChainTaxonomy = cloneChainTaxonomy(finding.ChainTaxonomy)
	}
	if finding.Exposure != nil {
		value := *finding.Exposure
		clone.Exposure = &value
	}
	if finding.Pain != nil {
		value := *finding.Pain
		clone.Pain = &value
	}
	if finding.Remediation != nil {
		value := *finding.Remediation
		clone.Remediation = &value
	}
	if finding.Suppression != nil {
		value := *finding.Suppression
		clone.Suppression = &value
	}
	if finding.VEX != nil {
		value := *finding.VEX
		value.Responses = append([]string(nil), finding.VEX.Responses...)
		clone.VEX = &value
	}
	if finding.WouldHaveBeenPain != nil {
		value := *finding.WouldHaveBeenPain
		clone.WouldHaveBeenPain = &value
	}
	if finding.WouldHaveBeenRemediation != nil {
		value := *finding.WouldHaveBeenRemediation
		clone.WouldHaveBeenRemediation = &value
	}
	return clone
}

func copyCVSSMap(values map[string]model.CVSSInfo) map[string]model.CVSSInfo {
	if len(values) == 0 {
		return nil
	}
	copied := make(map[string]model.CVSSInfo, len(values))
	for source, value := range values {
		copied[source] = cloneCVSSInfo(value)
	}
	return copied
}

// mergeCVSS adds evidence absent from the deterministic survivor. If the same
// source reports conflicting data, the survivor remains authoritative so the
// merge cannot change legacy selection or become input-order dependent later.
func mergeCVSS(destination, source map[string]model.CVSSInfo) map[string]model.CVSSInfo {
	if len(source) == 0 {
		return destination
	}
	if destination == nil {
		destination = make(map[string]model.CVSSInfo, len(source))
	}
	for authority, value := range source {
		if existing, exists := destination[authority]; exists {
			destination[authority] = mergeCVSSInfo(existing, value)
		} else {
			destination[authority] = cloneCVSSInfo(value)
		}
	}
	return destination
}

func mergeCVSSInfo(destination, source model.CVSSInfo) model.CVSSInfo {
	merged := cloneCVSSInfo(destination)
	if merged.V2Vector == "" {
		merged.V2Vector = source.V2Vector
	}
	if merged.V2Score == nil {
		merged.V2Score = cloneFloat64(source.V2Score)
	}
	if merged.V3Vector == "" {
		merged.V3Vector = source.V3Vector
	}
	if merged.V3Score == nil {
		merged.V3Score = cloneFloat64(source.V3Score)
	}
	if merged.V40Vector == "" {
		merged.V40Vector = source.V40Vector
	}
	if merged.V40Score == nil {
		merged.V40Score = cloneFloat64(source.V40Score)
	}
	return merged
}

func cloneCVSSInfo(value model.CVSSInfo) model.CVSSInfo {
	clone := value
	clone.V2Score = cloneFloat64(value.V2Score)
	clone.V3Score = cloneFloat64(value.V3Score)
	clone.V40Score = cloneFloat64(value.V40Score)
	return clone
}

func cloneFloat64(value *float64) *float64 {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

func cloneChainTaxonomy(in *model.ChainTaxonomyEvidence) *model.ChainTaxonomyEvidence {
	if in == nil {
		return nil
	}
	out := *in
	out.CAPECIDs = append([]string(nil), in.CAPECIDs...)
	out.ATTACKTechniqueIDs = append([]string(nil), in.ATTACKTechniqueIDs...)
	out.ATTACKTactics = append([]string(nil), in.ATTACKTactics...)
	out.PredecessorCAPECIDs = append([]string(nil), in.PredecessorCAPECIDs...)
	out.SuccessorCAPECIDs = append([]string(nil), in.SuccessorCAPECIDs...)
	out.ReasonCodes = append([]string(nil), in.ReasonCodes...)
	out.Paths = make([]model.ChainTaxonomyPath, len(in.Paths))
	for i, path := range in.Paths {
		out.Paths[i] = path
		out.Paths[i].PredecessorCAPECIDs = append([]string(nil), path.PredecessorCAPECIDs...)
		out.Paths[i].SuccessorCAPECIDs = append([]string(nil), path.SuccessorCAPECIDs...)
		out.Paths[i].ConsequenceImpacts = append([]string(nil), path.ConsequenceImpacts...)
		out.Paths[i].ATTACKTechniques = make([]model.ChainATTACKTechnique, len(path.ATTACKTechniques))
		for j, technique := range path.ATTACKTechniques {
			out.Paths[i].ATTACKTechniques[j] = technique
			out.Paths[i].ATTACKTechniques[j].Tactics = append([]string(nil), technique.Tactics...)
		}
	}
	return &out
}

func cloneAffected(affected []model.Affected) []model.Affected {
	if len(affected) == 0 {
		return nil
	}
	clone := make([]model.Affected, len(affected))
	for i, item := range affected {
		clone[i] = item
		if item.Exposure != nil {
			value := *item.Exposure
			clone[i].Exposure = &value
		}
		if item.Classification != nil {
			value := *item.Classification
			clone[i].Classification = &value
		}
		if item.Pain != nil {
			value := *item.Pain
			clone[i].Pain = &value
		}
		if item.Remediation != nil {
			value := *item.Remediation
			clone[i].Remediation = &value
		}
	}
	return clone
}

func severityAtLeast(got, min string) bool {
	if min == "" {
		return true
	}
	return severityRank(got) >= severityRank(min)
}

func severityRank(value string) int {
	switch strings.ToUpper(value) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "UNKNOWN":
		return 1
	default:
		return 0
	}
}

// formatCWEs renders the finding's CWEs for the table view as the first id plus a
// "(+N)" overflow marker when more are present.
func formatCWEs(cwes []string) string {
	switch len(cwes) {
	case 0:
		return ""
	case 1:
		return cwes[0]
	default:
		return fmt.Sprintf("%s (+%d)", cwes[0], len(cwes)-1)
	}
}

func formatEPSS(epss *model.EPSS) string {
	if epss == nil {
		return ""
	}
	return fmt.Sprintf("%.3f", epss.Score)
}

// worstPainTier returns the highest PAIN tier among a resource's findings.
func worstPainTier(findings []model.Finding) string {
	best := ""
	bestRank := 0
	for _, f := range findings {
		if f.Pain == nil {
			continue
		}
		if r := scoring.Rank(f.Pain.Tier); r > bestRank {
			bestRank, best = r, f.Pain.Tier
		}
	}
	return best
}

// soonestRemediation returns the shortest FedRAMP deadline among a resource's
// findings (findings with no deadline are ignored).
func soonestRemediation(findings []model.Finding) string {
	best := ""
	bestDays := math.Inf(1)
	for _, f := range findings {
		if f.Remediation == nil || f.Remediation.DeadlineDays < 0 {
			continue
		}
		if f.Remediation.DeadlineDays < bestDays {
			bestDays, best = f.Remediation.DeadlineDays, f.Remediation.Deadline
		}
	}
	return best
}

func formatPain(pain *model.Pain) string {
	if pain == nil {
		return ""
	}
	return pain.Tier
}

func formatRemediation(rem *model.Remediation) string {
	if rem == nil || rem.DeadlineDays < 0 {
		return ""
	}
	return rem.Deadline
}

func suppressionStatus(s *model.Suppression) string {
	if s == nil {
		return ""
	}
	return s.Status
}

func suppressionJustification(s *model.Suppression) string {
	if s == nil {
		return ""
	}
	if s.Justification != "" {
		return s.Justification
	}
	return s.ImpactStatement
}

func vulnrichmentValue(v *model.Vulnrichment, field string) string {
	if v == nil {
		return ""
	}
	switch field {
	case "automatable":
		return v.Automatable
	case "exploitation":
		return v.Exploitation
	case "technicalImpact":
		return v.TechnicalImpact
	default:
		return ""
	}
}

func formatAffectedResources(refs []model.ResourceRef) string {
	values := make([]string, 0, len(refs))
	for _, ref := range refs {
		values = append(values, resourceLabel(ref))
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func formatResourceImages(images []model.ContainerImage) string {
	values := make([]string, 0, len(images))
	for _, image := range images {
		values = append(values, image.ImageRef)
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func formatExposure(exposure *model.Exposure) string {
	if exposure == nil {
		return "unknown"
	}
	if exposure.InternetAccessible {
		return "yes"
	}
	if exposure.RouteKind == "Service/NodePort" {
		return "nodeport"
	}
	if exposure.AssessmentStatus == "unassessed" {
		return "unknown"
	}
	if exposure.Protection != nil && exposure.Protection.Enabled {
		return "protected"
	}
	return "no"
}

func resourceLabel(ref model.ResourceRef) string {
	parts := []string{ref.Kind, resourceScope(ref), ref.Name}
	if ref.ContainerName != "" {
		parts = append(parts, ref.ContainerName)
	}
	return strings.Join(parts, "/")
}

func resourceScope(ref model.ResourceRef) string {
	if ref.Namespace != "" {
		return ref.Namespace
	}
	if ref.Project != "" && ref.Region != "" {
		return ref.Project + "/" + ref.Region
	}
	if ref.Project != "" {
		return ref.Project
	}
	return ref.Region
}

func resourceSortKey(ref model.ResourceRef) string {
	return strings.Join([]string{ref.Provider, ref.Project, ref.Region, ref.Namespace, ref.Kind, ref.Name, ref.ContainerType, ref.ContainerName}, "\x00")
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
