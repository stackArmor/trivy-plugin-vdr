package lambda

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awslambda "github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

const gatewayProvider = "aws-api-gateway"

type gatewayEndpoint struct {
	host      string
	prefix    string
	mutualTLS bool
}

type gatewayStage struct {
	apiID, name, region, kind string
	variables                 map[string]string
	endpoints                 []gatewayEndpoint
}

type gatewayRoute struct {
	target, method, path string
	authorized           bool
}

type gatewayIntegration struct {
	Ref            string `json:"$ref"`
	Type           string `json:"type"`
	URI            string `json:"uri"`
	ConnectionType string `json:"connectionType"`
}

type gatewayOperation struct {
	Integration gatewayIntegration     `json:"x-amazon-apigateway-integration"`
	Security    *[]map[string][]string `json:"security"`
	Default     bool                   `json:"isDefaultRoute"`
}

var gatewayStageVariable = regexp.MustCompile(`\$\{stageVariables\.([\w]+)\}`)

// deployedRoutes reads only paths whose deployed integration invokes a Lambda
// ARN. Authorizer-only references and unattached integrations are excluded.
func deployedRoutes(body []byte, variables map[string]string) ([]gatewayRoute, error) {
	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Security   []map[string][]string                 `json:"security"`
		Policy     json.RawMessage                       `json:"x-amazon-apigateway-policy"`
		Components struct {
			Integrations map[string]gatewayIntegration `json:"x-amazon-apigateway-integrations"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &spec); err != nil {
		return nil, fmt.Errorf("decode stage export: %w", err)
	}
	// A REST resource policy can restrict stage paths to VPC endpoints or
	// other network sources. Do not infer public access from this export.
	if len(spec.Policy) != 0 && string(spec.Policy) != "null" {
		return nil, nil
	}
	var routes []gatewayRoute
	for _, path := range slices.Sorted(maps.Keys(spec.Paths)) {
		operations := spec.Paths[path]
		for _, key := range slices.Sorted(maps.Keys(operations)) {
			method := strings.ToUpper(key)
			switch key {
			case "x-amazon-apigateway-any-method":
				method = "ANY"
			case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			default:
				continue
			}
			var op gatewayOperation
			if err := json.Unmarshal(operations[key], &op); err != nil {
				return nil, fmt.Errorf("decode stage route %s %s: %w", method, path, err)
			}
			integration := op.Integration
			if name, ok := strings.CutPrefix(integration.Ref, "#/components/x-amazon-apigateway-integrations/"); ok {
				name = strings.NewReplacer("~1", "/", "~0", "~").Replace(name)
				integration = spec.Components.Integrations[name]
			}
			if (!strings.EqualFold(integration.Type, "aws_proxy") && !strings.EqualFold(integration.Type, "aws")) || strings.EqualFold(integration.ConnectionType, "vpc_link") {
				continue
			}
			uri := gatewayStageVariable.ReplaceAllStringFunc(integration.URI, func(expr string) string {
				key := expr[len("${stageVariables.") : len(expr)-1]
				if value, ok := variables[key]; ok {
					return value
				}
				return expr
			})
			if target := integrationTarget(uri); target != "" {
				security := spec.Security
				if op.Security != nil {
					security = *op.Security
				}
				routePath := path
				if op.Default && key == "x-amazon-apigateway-any-method" {
					routePath = "/*"
				}
				routes = append(routes, gatewayRoute{target: target, method: method, path: routePath, authorized: requiresAuthorization(security)})
			}
		}
	}
	return routes, nil
}

func requiresAuthorization(security []map[string][]string) bool {
	return len(security) != 0 && !slices.ContainsFunc(security, func(s map[string][]string) bool { return len(s) == 0 })
}

func integrationTarget(uri string) string {
	if strings.Contains(uri, "${") {
		return ""
	}
	id, err := arn.Parse(uri)
	if err != nil {
		return ""
	}
	if id.Service == "apigateway" && id.AccountID == "lambda" && strings.HasPrefix(id.Resource, "path/") {
		_, target, ok := strings.Cut(id.Resource, "/2015-03-31/functions/")
		if !ok || !strings.HasSuffix(target, "/invocations") {
			return ""
		}
		id, err = arn.Parse(strings.TrimSuffix(target, "/invocations"))
	}
	if err != nil || id.Service != "lambda" || id.Region == "" || id.AccountID == "" || !strings.HasPrefix(id.Resource, "function:") {
		return ""
	}
	return id.String()
}

type gatewayCollector struct {
	cfg       aws.Config
	functions map[string]string // function ARN to the version invoked without a qualifier
	versions  map[string]bool
	observed  map[string]model.Exposure
	aliases   map[string][]string
	warnings  []string
}

func collectGatewayExposure(ctx context.Context, cfg aws.Config, inventory *model.Inventory) (map[string]model.Exposure, []string) {
	c := gatewayCollector{
		cfg: cfg, functions: map[string]string{}, versions: map[string]bool{},
		observed: map[string]model.Exposure{}, aliases: map[string][]string{},
	}
	for _, resource := range inventory.Resources {
		base := resource.Resource.UID
		if resource.ProviderMetadata["lambda.managedInstances"] == "true" {
			c.functions[base] = base + ":" + latestPublished
		} else if c.functions[base] == "" {
			c.functions[base] = base
		}
		c.versions[resource.Resource.CanonicalID] = true
	}
	for _, functionARN := range slices.Sorted(maps.Keys(c.functions)) {
		c.collectFunctionURLs(ctx, functionARN)
	}
	for _, region := range inventory.Cloud.Regions {
		regional := cfg
		regional.Region = region
		c.collectRegion(ctx, regional)
	}
	return c.observed, c.warnings
}

func (c *gatewayCollector) warn(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

func (c *gatewayCollector) addStage(ctx context.Context, stage gatewayStage, body []byte) {
	routes, err := deployedRoutes(body, stage.variables)
	if err != nil {
		c.warn("API Gateway %s/%s in %s: %v", stage.apiID, stage.name, stage.region, err)
		return
	}
	for _, route := range routes {
		for _, versionARN := range c.targetVersions(ctx, route.target) {
			if !c.versions[versionARN] {
				continue
			}
			for _, endpoint := range stage.endpoints {
				c.addRoute(stage, route, endpoint, versionARN)
			}
		}
	}
}

func (c *gatewayCollector) targetVersions(ctx context.Context, target string) []string {
	id, err := arn.Parse(target)
	if err != nil {
		return nil
	}
	name, qualifier, _ := strings.Cut(strings.TrimPrefix(id.Resource, "function:"), ":")
	id.Resource = "function:" + name
	base := id.String()
	defaultVersion := c.functions[base]
	if defaultVersion == "" {
		return nil
	}
	if qualifier == "" {
		return []string{defaultVersion}
	}
	if qualifier == latestPublished {
		return []string{target}
	}
	if qualifier == latest {
		return []string{base}
	}
	if _, err := strconv.ParseUint(qualifier, 10, 64); err == nil {
		return []string{target}
	}
	if versions, ok := c.aliases[target]; ok {
		return versions
	}
	cfg := c.cfg
	cfg.Region = id.Region
	alias, err := awslambda.NewFromConfig(cfg).GetAlias(ctx, &awslambda.GetAliasInput{
		FunctionName: aws.String(base), Name: aws.String(qualifier),
	})
	if err != nil {
		c.warn("resolve Lambda alias %s used by an internet endpoint: %v", target, err)
		c.aliases[target] = nil
		return nil
	}
	var versions []string
	var additionalWeight float64
	if alias.RoutingConfig != nil {
		weights := alias.RoutingConfig.AdditionalVersionWeights
		for _, version := range slices.Sorted(maps.Keys(weights)) {
			if weights[version] > 0 {
				additionalWeight += weights[version]
				versions = append(versions, base+":"+version)
			}
		}
	}
	if version := aws.ToString(alias.FunctionVersion); version != "" && additionalWeight < 1 {
		if version == latest {
			versions = append(versions, base)
		} else {
			versions = append(versions, base+":"+version)
		}
	}
	c.aliases[target] = versions
	return versions
}

func (c *gatewayCollector) addRoute(stage gatewayStage, route gatewayRoute, endpoint gatewayEndpoint, versionARN string) {
	name := stage.apiID + "/" + stage.name
	path := "/" + strings.TrimPrefix(route.path, "/")
	if endpoint.prefix != "" {
		path = "/" + endpoint.prefix + path
	}
	entry := model.RouteMetadata{
		Kind: stage.kind, Name: name, Hostnames: []string{endpoint.host},
		Paths: []model.RoutePath{{Type: "PathPattern", Value: path}}, BackendService: versionARN,
		FrontendProtocol: "HTTPS",
	}
	evidence := fmt.Sprintf("API Gateway %s stage %s in %s: %s https://%s%s invokes %s",
		stage.apiID, stage.name, stage.region, route.method, endpoint.host, path, route.target)
	if route.target != versionARN {
		evidence += " → " + versionARN
	}
	if route.authorized {
		evidence += " (route authorization configured)"
	}
	if endpoint.mutualTLS {
		evidence += " (custom domain requires mutual TLS)"
	}
	exposure, ok := c.observed[versionARN]
	if !ok {
		exposure = model.Exposure{
			InternetAccessible: true, AssessmentStatus: "assessed", AssessmentBasis: "observed",
			Provider: gatewayProvider, RouteKind: stage.kind, RouteName: name,
		}
		if route.authorized || endpoint.mutualTLS {
			exposure.Protection = &model.AccessProtection{Type: "api-gateway-auth", Enabled: true, Provider: gatewayProvider}
		}
	} else if !route.authorized && !endpoint.mutualTLS {
		exposure.Protection = nil
	}
	if !slices.Contains(exposure.Evidence, evidence) {
		exposure.Routes = append(exposure.Routes, entry)
		exposure.Evidence = append(exposure.Evidence, evidence)
	}
	c.observed[versionARN] = exposure
}

func (c *gatewayCollector) collectFunctionURLs(ctx context.Context, functionARN string) {
	id, err := arn.Parse(functionARN)
	if err != nil {
		return
	}
	cfg := c.cfg
	cfg.Region = id.Region
	pages := awslambda.NewListFunctionUrlConfigsPaginator(awslambda.NewFromConfig(cfg), &awslambda.ListFunctionUrlConfigsInput{
		FunctionName: aws.String(functionARN),
	}, func(options *awslambda.ListFunctionUrlConfigsPaginatorOptions) { options.StopOnDuplicateToken = true })
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			c.warn("list Lambda Function URLs for %s: %v", functionARN, err)
			return
		}
		for _, config := range page.FunctionUrlConfigs {
			endpoint, err := url.Parse(aws.ToString(config.FunctionUrl))
			target := aws.ToString(config.FunctionArn)
			if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
				(target != functionARN && !strings.HasPrefix(target, functionARN+":")) {
				continue
			}
			for _, version := range c.targetVersions(ctx, target) {
				if !c.versions[version] {
					continue
				}
				auth := string(config.AuthType)
				exposure, exists := c.observed[version]
				if !exists {
					exposure = model.Exposure{
						InternetAccessible: true, AssessmentStatus: "assessed", AssessmentBasis: "observed",
						Provider: Provider, RouteKind: "LambdaFunctionURL", RouteName: target,
					}
					if auth == "AWS_IAM" {
						exposure.Protection = &model.AccessProtection{Type: "aws-iam", Enabled: true, Provider: Provider}
					}
				} else if auth != "AWS_IAM" {
					exposure.Protection = nil
				}
				exposure.Routes = append(exposure.Routes, model.RouteMetadata{
					Kind: "LambdaFunctionURL", Name: target, Hostnames: []string{endpoint.Hostname()},
					BackendService: version, FrontendProtocol: "HTTPS",
				})
				exposure.Evidence = append(exposure.Evidence, fmt.Sprintf("Lambda Function URL https://%s invokes %s (authentication: %s)", endpoint.Hostname(), version, auth))
				c.observed[version] = exposure
			}
		}
	}
}
