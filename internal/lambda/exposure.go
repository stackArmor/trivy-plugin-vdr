package lambda

import (
	"strings"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

// AnalyzeExposure prefers an observed public route. A function without a
// supported route or a valid operator declaration remains unassessed.
func AnalyzeExposure(inventory *model.Inventory, observed map[string]model.Exposure) map[model.ResourceRef]model.Exposure {
	const reachableTag = "vdr.fedramp.io/internet-reachable"
	const justificationTag = reachableTag + "-justification"
	exposures := make(map[model.ResourceRef]model.Exposure, len(inventory.Resources))
	for _, resource := range inventory.Resources {
		reachability := strings.ToLower(strings.TrimSpace(resource.Labels[reachableTag]))
		justification := strings.TrimSpace(resource.Labels[justificationTag])
		exposure := model.Exposure{Provider: Provider, AssessmentStatus: "unassessed"}
		switch {
		case observed[resource.Resource.CanonicalID].InternetAccessible:
			exposure = observed[resource.Resource.CanonicalID]
			if reachability == "false" {
				exposure.Evidence = append(exposure.Evidence, "observed public route takes precedence over Lambda tag "+reachableTag+"=false")
			}
		case reachability == "true" || (reachability == "false" && justification != ""):
			exposure.InternetAccessible = reachability == "true"
			exposure.AssessmentStatus = "assessed"
			exposure.AssessmentBasis = "attested"
			exposure.Evidence = []string{"declared by Lambda tag " + reachableTag + "=" + reachability}
			if justification != "" {
				exposure.Evidence = append(exposure.Evidence, "justification: "+justification)
			}
		case reachability == "false":
			exposure.Evidence = []string{"Lambda tag " + reachableTag + "=false has no " + justificationTag}
		case reachability != "":
			exposure.Evidence = []string{"Lambda tag " + reachableTag + " must be true or false"}
		default:
			exposure.Evidence = []string{"No supported public API Gateway route, Function URL, or Lambda reachability tag"}
		}
		for _, image := range resource.Images {
			ref := resource.Resource
			ref.ContainerName = image.Name
			ref.ContainerType = image.ContainerType
			exposures[ref] = exposure
		}
	}
	return exposures
}
