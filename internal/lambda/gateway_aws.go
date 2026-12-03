package lambda

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	resttypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	v2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
)

type gatewayStageKey struct{ api, stage string }
type gatewayMappings map[gatewayStageKey][]gatewayEndpoint

func (c *gatewayCollector) collectRegion(ctx context.Context, cfg aws.Config) {
	rest := apigateway.NewFromConfig(cfg)
	v2 := apigatewayv2.NewFromConfig(cfg)
	restAPIs := c.listRESTAPIs(ctx, rest, cfg.Region)
	httpAPIs := c.listHTTPAPIs(ctx, v2, cfg.Region)
	customOnly := map[string]bool{}
	for _, api := range restAPIs {
		if api.DisableExecuteApiEndpoint {
			customOnly[aws.ToString(api.Id)] = true
		}
	}
	for _, api := range httpAPIs {
		if aws.ToBool(api.DisableExecuteApiEndpoint) {
			customOnly[aws.ToString(api.ApiId)] = true
		}
	}
	mappings := gatewayMappings{}
	if len(customOnly) != 0 {
		if len(restAPIs) != 0 {
			c.collectRESTMappings(ctx, rest, cfg.Region, customOnly, mappings)
		}
		c.collectV2Mappings(ctx, v2, cfg.Region, customOnly, mappings)
	}
	for _, api := range restAPIs {
		c.collectRESTStages(ctx, rest, cfg.Region, api, mappings)
	}
	for _, api := range httpAPIs {
		c.collectHTTPStages(ctx, v2, cfg.Region, api, mappings)
	}
}

func publicRESTEndpoint(cfg *resttypes.EndpointConfiguration) bool {
	return cfg != nil && !slices.Contains(cfg.Types, resttypes.EndpointTypePrivate) &&
		(slices.Contains(cfg.Types, resttypes.EndpointTypeRegional) || slices.Contains(cfg.Types, resttypes.EndpointTypeEdge))
}

func (c *gatewayCollector) listRESTAPIs(ctx context.Context, client *apigateway.Client, region string) []resttypes.RestApi {
	var apis []resttypes.RestApi
	pages := apigateway.NewGetRestApisPaginator(client, &apigateway.GetRestApisInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			c.warn("list API Gateway REST APIs in %s: %v", region, err)
			break
		}
		for _, api := range page.Items {
			if aws.ToString(api.Id) != "" && publicRESTEndpoint(api.EndpointConfiguration) && strings.TrimSpace(aws.ToString(api.Policy)) == "" {
				apis = append(apis, api)
			}
		}
	}
	return apis
}

func (c *gatewayCollector) listHTTPAPIs(ctx context.Context, client *apigatewayv2.Client, region string) []v2types.Api {
	var apis []v2types.Api
	pages := gatewayPages(func(token *string) ([]v2types.Api, *string, error) {
		page, err := client.GetApis(ctx, &apigatewayv2.GetApisInput{NextToken: token})
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.NextToken, nil
	})
	for api, err := range pages {
		if err != nil {
			c.warn("list API Gateway HTTP APIs in %s: %v", region, err)
			break
		}
		if aws.ToString(api.ApiId) != "" && api.ProtocolType == v2types.ProtocolTypeHttp {
			apis = append(apis, api)
		}
	}
	return apis
}

func (c *gatewayCollector) collectRESTStages(ctx context.Context, client *apigateway.Client, region string, api resttypes.RestApi, mappings gatewayMappings) {
	id := aws.ToString(api.Id)
	if api.DisableExecuteApiEndpoint && !mappings.hasAPI(id) {
		return
	}
	stages, err := client.GetStages(ctx, &apigateway.GetStagesInput{RestApiId: api.Id})
	if err != nil {
		c.warn("list API Gateway REST API %s stages in %s: %v", id, region, err)
		return
	}
	for _, stage := range stages.Item {
		name := aws.ToString(stage.StageName)
		deployment := aws.ToString(stage.DeploymentId)
		if name == "" || deployment == "" {
			continue
		}
		endpoints := mappings[gatewayStageKey{id, name}]
		if !api.DisableExecuteApiEndpoint {
			endpoints = []gatewayEndpoint{{host: restExecuteAPIHost(region, id), prefix: name}}
		}
		if len(endpoints) == 0 {
			continue
		}
		canary := stage.CanarySettings
		sameDeployment := canary != nil && deployment == aws.ToString(canary.DeploymentId)
		if canary != nil && canary.PercentTraffic >= 100 && !sameDeployment {
			continue
		}
		out, err := client.GetExport(ctx, &apigateway.GetExportInput{
			RestApiId: api.Id, StageName: stage.StageName, Accepts: aws.String("application/json"),
			ExportType: aws.String("oas30"), Parameters: map[string]string{"extensions": "integrations"},
		})
		if err != nil {
			c.warn("export API Gateway REST API %s stage %s in %s: %v", id, name, region, err)
			continue
		}
		deployed := gatewayStage{apiID: id, name: name, region: region, kind: "APIGatewayREST", variables: stage.Variables, endpoints: endpoints}
		if canary == nil || canary.PercentTraffic < 100 {
			c.addStage(ctx, deployed, out.Body)
		}
		if sameDeployment && canary.PercentTraffic > 0 {
			deployed.variables = make(map[string]string, len(stage.Variables)+len(canary.StageVariableOverrides))
			maps.Copy(deployed.variables, stage.Variables)
			maps.Copy(deployed.variables, canary.StageVariableOverrides)
			c.addStage(ctx, deployed, out.Body)
		}
	}
}

func restExecuteAPIHost(region, id string) string {
	suffix := "amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		suffix = "amazonaws.com.cn"
	}
	return id + ".execute-api." + region + "." + suffix
}

func (c *gatewayCollector) collectHTTPStages(ctx context.Context, client *apigatewayv2.Client, region string, api v2types.Api, mappings gatewayMappings) {
	id := aws.ToString(api.ApiId)
	disabled := aws.ToBool(api.DisableExecuteApiEndpoint)
	endpoint, err := url.Parse(aws.ToString(api.ApiEndpoint))
	if (disabled && !mappings.hasAPI(id)) || (!disabled && (err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "")) {
		return
	}
	pages := gatewayPages(func(token *string) ([]v2types.Stage, *string, error) {
		page, err := client.GetStages(ctx, &apigatewayv2.GetStagesInput{ApiId: api.ApiId, NextToken: token})
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.NextToken, nil
	})
	for stage, err := range pages {
		if err != nil {
			c.warn("list API Gateway HTTP API %s stages in %s: %v", id, region, err)
			break
		}
		name := aws.ToString(stage.StageName)
		if name == "" || (aws.ToString(stage.DeploymentId) == "" && !aws.ToBool(stage.AutoDeploy)) {
			continue
		}
		endpoints := mappings[gatewayStageKey{id, name}]
		if !disabled {
			prefix := name
			if name == "$default" {
				prefix = ""
			}
			endpoints = []gatewayEndpoint{{host: endpoint.Hostname(), prefix: prefix}}
		}
		if len(endpoints) == 0 {
			continue
		}
		out, err := client.ExportApi(ctx, &apigatewayv2.ExportApiInput{
			ApiId: api.ApiId, StageName: stage.StageName, IncludeExtensions: aws.Bool(true),
			OutputType: aws.String("JSON"), Specification: aws.String("OAS30"),
		})
		if err != nil {
			c.warn("export API Gateway HTTP API %s stage %s in %s: %v", id, name, region, err)
			continue
		}
		c.addStage(ctx, gatewayStage{apiID: id, name: name, region: region, kind: "APIGatewayHTTP", variables: stage.StageVariables, endpoints: endpoints}, out.Body)
	}
}

func (m gatewayMappings) hasAPI(api string) bool {
	for key := range m {
		if key.api == api {
			return true
		}
	}
	return false
}

func (m gatewayMappings) add(targets map[string]bool, id, stage, base, host string, mutualTLS bool) {
	if !targets[id] || stage == "" || stage == "(none)" || host == "" {
		return
	}
	if base == "(none)" {
		base = ""
	}
	key := gatewayStageKey{id, stage}
	endpoint := gatewayEndpoint{host: host, prefix: strings.Trim(base, "/"), mutualTLS: mutualTLS}
	if !slices.Contains(m[key], endpoint) {
		m[key] = append(m[key], endpoint)
	}
}

func (c *gatewayCollector) collectRESTMappings(ctx context.Context, client *apigateway.Client, region string, targets map[string]bool, mappings gatewayMappings) {
	pages := apigateway.NewGetDomainNamesPaginator(client, &apigateway.GetDomainNamesInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			c.warn("list API Gateway REST custom domains in %s: %v", region, err)
			return
		}
		for _, domain := range page.Items {
			if domain.DomainNameStatus != resttypes.DomainNameStatusAvailable || !publicRESTEndpoint(domain.EndpointConfiguration) ||
				(domain.RoutingMode != "" && domain.RoutingMode != resttypes.RoutingModeBasePathMappingOnly) {
				continue
			}
			host := aws.ToString(domain.DomainName)
			mutualTLS := domain.MutualTlsAuthentication != nil && aws.ToString(domain.MutualTlsAuthentication.TruststoreUri) != ""
			paths := apigateway.NewGetBasePathMappingsPaginator(client, &apigateway.GetBasePathMappingsInput{DomainName: domain.DomainName})
			for paths.HasMorePages() {
				page, err := paths.NextPage(ctx)
				if err != nil {
					c.warn("list API Gateway base path mappings for %s in %s: %v", host, region, err)
					break
				}
				for _, path := range page.Items {
					mappings.add(targets, aws.ToString(path.RestApiId), aws.ToString(path.Stage), aws.ToString(path.BasePath), host, mutualTLS)
				}
			}
		}
	}
}

func (c *gatewayCollector) collectV2Mappings(ctx context.Context, client *apigatewayv2.Client, region string, targets map[string]bool, mappings gatewayMappings) {
	pages := gatewayPages(func(token *string) ([]v2types.DomainName, *string, error) {
		page, err := client.GetDomainNames(ctx, &apigatewayv2.GetDomainNamesInput{NextToken: token})
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.NextToken, nil
	})
	for domain, err := range pages {
		if err != nil {
			c.warn("list API Gateway v2 custom domains in %s: %v", region, err)
			break
		}
		if domain.RoutingMode != "" && domain.RoutingMode != v2types.RoutingModeApiMappingOnly {
			continue
		}
		public := slices.ContainsFunc(domain.DomainNameConfigurations, func(cfg v2types.DomainNameConfiguration) bool {
			return cfg.DomainNameStatus == v2types.DomainNameStatusAvailable && (cfg.EndpointType == v2types.EndpointTypeRegional || cfg.EndpointType == v2types.EndpointTypeEdge)
		})
		if !public || aws.ToString(domain.DomainName) == "" {
			continue
		}
		c.collectV2DomainMappings(ctx, client, region, domain, targets, mappings)
	}
}

func (c *gatewayCollector) collectV2DomainMappings(ctx context.Context, client *apigatewayv2.Client, region string, domain v2types.DomainName, targets map[string]bool, mappings gatewayMappings) {
	pages := gatewayPages(func(token *string) ([]v2types.ApiMapping, *string, error) {
		page, err := client.GetApiMappings(ctx, &apigatewayv2.GetApiMappingsInput{DomainName: domain.DomainName, NextToken: token})
		if err != nil {
			return nil, nil, err
		}
		return page.Items, page.NextToken, nil
	})
	host := aws.ToString(domain.DomainName)
	mutualTLS := domain.MutualTlsAuthentication != nil && aws.ToString(domain.MutualTlsAuthentication.TruststoreUri) != ""
	for path, err := range pages {
		if err != nil {
			c.warn("list API Gateway API mappings for %s in %s: %v", host, region, err)
			break
		}
		mappings.add(targets, aws.ToString(path.ApiId), aws.ToString(path.Stage), aws.ToString(path.ApiMappingKey), host, mutualTLS)
	}
}

// The SDK does not provide paginators for these API Gateway v2 operations.
func gatewayPages[T any](fetch func(*string) ([]T, *string, error)) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var token *string
		seen := map[string]bool{}
		for {
			items, next, err := fetch(token)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range items {
				if !yield(item, nil) {
					return
				}
			}
			value := aws.ToString(next)
			if value == "" {
				return
			}
			if seen[value] {
				var zero T
				yield(zero, fmt.Errorf("API Gateway returned a repeated pagination token"))
				return
			}
			seen[value] = true
			token = next
		}
	}
}
