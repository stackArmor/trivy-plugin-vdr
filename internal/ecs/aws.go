package ecs

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/stackArmor/trivy-plugin-vdr/internal/awsconfig"
)

// ClientOptions selects the AWS credentials for every ECS, EC2, ELB and
// Secrets Manager call. Both are optional; see internal/awsconfig.
type ClientOptions struct {
	Profile string
	RoleARN string
}

type runtimeSnapshotEntry struct {
	snapshot regionRuntimeSnapshot
	err      error
}

type AWSClient struct {
	options   ClientOptions
	clients   map[string]awsInventoryClient
	runtimes  map[string]ecsRuntimeAPI
	elbs      map[string]elbAPI
	ec2s      map[string]ec2API
	secrets   map[string]*secretsmanager.Client
	cfgs      map[string]aws.Config
	snapshots map[string]runtimeSnapshotEntry
}

func NewAWSClient(ctx context.Context, options ...ClientOptions) (*AWSClient, error) {
	var clientOptions ClientOptions
	if len(options) > 0 {
		clientOptions = options[0]
	}
	return &AWSClient{
		options:   clientOptions,
		clients:   map[string]awsInventoryClient{},
		runtimes:  map[string]ecsRuntimeAPI{},
		elbs:      map[string]elbAPI{},
		ec2s:      map[string]ec2API{},
		secrets:   map[string]*secretsmanager.Client{},
		cfgs:      map[string]aws.Config{},
		snapshots: map[string]runtimeSnapshotEntry{},
	}, nil
}

func (c *AWSClient) Close() error {
	return nil
}

func (c *AWSClient) ListTaskDefinitions(ctx context.Context, region string) ([]TaskDefinition, error) {
	taskDefinitions, _, err := c.ListTaskDefinitionsWithScope(ctx, region, TaskDefinitionScopeInUse)
	return taskDefinitions, err
}

func (c *AWSClient) ListTaskDefinitionsWithScope(ctx context.Context, region string, scope TaskDefinitionScope) ([]TaskDefinition, []string, error) {
	resolvedScope, err := ParseTaskDefinitionScope(string(scope))
	if err != nil {
		return nil, nil, err
	}
	client, err := c.inventoryClient(ctx, region)
	if err != nil {
		return nil, nil, err
	}
	switch resolvedScope {
	case TaskDefinitionScopeAll:
		taskDefinitions, err := client.ListTaskDefinitions(ctx, region)
		return taskDefinitions, nil, err
	case TaskDefinitionScopeInUse:
		snapshot, err := c.runtimeSnapshot(ctx, region)
		if err != nil {
			return nil, nil, fmt.Errorf("collect active ECS services and running tasks for task-definition-scope=%s: %w", resolvedScope, err)
		}
		arns := referencedTaskDefinitionARNs(snapshot)
		if len(arns) == 0 {
			return nil, nil, nil
		}
		taskDefinitions, err := client.describeTaskDefinitions(ctx, region, arns)
		return taskDefinitions, nil, err
	case TaskDefinitionScopeLatest:
		var warnings []string
		var referenced []string
		snapshot, snapErr := c.runtimeSnapshot(ctx, region)
		if snapErr != nil {
			warnings = append(warnings, fmt.Sprintf("ECS in %s: could not read active services/tasks (%v); scanning latest ACTIVE task definition revision per family only", region, snapErr))
		} else {
			referenced = referencedTaskDefinitionARNs(snapshot)
		}
		activeARNs, err := client.listActiveTaskDefinitionARNs(ctx)
		if err != nil {
			return nil, warnings, err
		}
		latestARNs := latestTaskDefinitionARNs(activeARNs)
		combined := uniqueSortedStrings(append(append([]string(nil), referenced...), latestARNs...))
		taskDefinitions, err := client.describeTaskDefinitions(ctx, region, combined)
		return taskDefinitions, warnings, err
	default:
		return nil, nil, fmt.Errorf("invalid task-definition-scope %q: must be in-use, latest, or all", scope)
	}
}

func (c *AWSClient) GetSecretString(ctx context.Context, region, secretARN string) (string, error) {
	if c.secrets == nil {
		c.secrets = map[string]*secretsmanager.Client{}
	}
	client, ok := c.secrets[region]
	if !ok {
		cfg, err := c.config(ctx, region)
		if err != nil {
			return "", err
		}
		client = secretsmanager.NewFromConfig(cfg)
		c.secrets[region] = client
	}
	out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(secretARN)})
	if err != nil {
		return "", err
	}
	if out.SecretString == nil {
		return "", fmt.Errorf("secret has no string value")
	}
	return *out.SecretString, nil
}

func (c *AWSClient) CollectRuntimeSignals(ctx context.Context, regions []string) ([]RuntimeSignal, []string) {
	var signals []RuntimeSignal
	var warnings []string
	for _, region := range regions {
		snapshot, err := c.runtimeSnapshot(ctx, region)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ECS runtime in %s unavailable: %v", region, err))
			continue
		}
		signals = append(signals, runtimeSignalsFromSnapshot(snapshot)...)
	}
	return signals, warnings
}

func (c *AWSClient) CollectExposureGraph(ctx context.Context, regions []string, taskDefinitions []TaskDefinition) (ExposureGraph, []string) {
	graph := ExposureGraph{Ports: taskDefinitionPorts(taskDefinitions)}
	var warnings []string
	for _, region := range regions {
		snapshot, err := c.runtimeSnapshot(ctx, region)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ECS exposure in %s unavailable: %v", region, err))
			continue
		}
		elbClient, err := c.elbClient(ctx, region)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ECS exposure in %s unavailable: %v", region, err))
			continue
		}
		ec2Client, err := c.ec2Client(ctx, region)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ECS exposure in %s unavailable: %v", region, err))
			continue
		}
		regionGraph, err := (awsExposureClient{
			elb: elbClient,
			ec2: ec2Client,
		}).collectExposureGraphFromSnapshot(ctx, snapshot, taskDefinitionsInRegion(taskDefinitions, region))
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ECS exposure in %s unavailable: %v", region, err))
			continue
		}
		graph.Services = append(graph.Services, regionGraph.Services...)
		graph.LoadBalancers = append(graph.LoadBalancers, regionGraph.LoadBalancers...)
		graph.Tasks = append(graph.Tasks, regionGraph.Tasks...)
		graph.SecurityGroups = append(graph.SecurityGroups, regionGraph.SecurityGroups...)
		for key, ports := range regionGraph.Ports {
			graph.Ports[key] = ports
		}
	}
	return graph, warnings
}

func (c *AWSClient) inventoryClient(ctx context.Context, region string) (awsInventoryClient, error) {
	if c.clients == nil {
		c.clients = map[string]awsInventoryClient{}
	}
	if client, ok := c.clients[region]; ok {
		return client, nil
	}
	cfg, err := c.config(ctx, region)
	if err != nil {
		return awsInventoryClient{}, err
	}
	ecsClient := awsecs.NewFromConfig(cfg)
	client := awsInventoryClient{region: region, ecs: ecsClient}
	c.clients[region] = client
	if c.runtimes == nil {
		c.runtimes = map[string]ecsRuntimeAPI{}
	}
	if _, ok := c.runtimes[region]; !ok {
		c.runtimes[region] = ecsClient
	}
	return client, nil
}

func (c *AWSClient) runtimeAPI(ctx context.Context, region string) (ecsRuntimeAPI, error) {
	if c.runtimes == nil {
		c.runtimes = map[string]ecsRuntimeAPI{}
	}
	if client, ok := c.runtimes[region]; ok {
		return client, nil
	}
	cfg, err := c.config(ctx, region)
	if err != nil {
		return nil, err
	}
	ecsClient := awsecs.NewFromConfig(cfg)
	c.runtimes[region] = ecsClient
	if c.clients == nil {
		c.clients = map[string]awsInventoryClient{}
	}
	if _, ok := c.clients[region]; !ok {
		c.clients[region] = awsInventoryClient{region: region, ecs: ecsClient}
	}
	return ecsClient, nil
}

func (c *AWSClient) elbClient(ctx context.Context, region string) (elbAPI, error) {
	if c.elbs == nil {
		c.elbs = map[string]elbAPI{}
	}
	if client, ok := c.elbs[region]; ok {
		return client, nil
	}
	cfg, err := c.config(ctx, region)
	if err != nil {
		return nil, err
	}
	client := elbv2.NewFromConfig(cfg)
	c.elbs[region] = client
	return client, nil
}

func (c *AWSClient) ec2Client(ctx context.Context, region string) (ec2API, error) {
	if c.ec2s == nil {
		c.ec2s = map[string]ec2API{}
	}
	if client, ok := c.ec2s[region]; ok {
		return client, nil
	}
	cfg, err := c.config(ctx, region)
	if err != nil {
		return nil, err
	}
	client := awsec2.NewFromConfig(cfg)
	c.ec2s[region] = client
	return client, nil
}

func (c *AWSClient) runtimeSnapshot(ctx context.Context, region string) (regionRuntimeSnapshot, error) {
	if c.snapshots == nil {
		c.snapshots = map[string]runtimeSnapshotEntry{}
	}
	if entry, ok := c.snapshots[region]; ok {
		return entry.snapshot, entry.err
	}
	api, err := c.runtimeAPI(ctx, region)
	if err != nil {
		c.snapshots[region] = runtimeSnapshotEntry{err: err}
		return regionRuntimeSnapshot{}, err
	}
	snapshot, err := (awsRuntimeClient{ecs: api}).collectRegionSnapshot(ctx)
	c.snapshots[region] = runtimeSnapshotEntry{snapshot: snapshot, err: err}
	return snapshot, err
}

func (c *AWSClient) config(ctx context.Context, region string) (aws.Config, error) {
	if c.cfgs == nil {
		c.cfgs = map[string]aws.Config{}
	}
	if cfg, ok := c.cfgs[region]; ok {
		return cfg, nil
	}
	cfg, err := awsconfig.Load(ctx, region, c.options.Profile, c.options.RoleARN)
	if err != nil {
		return aws.Config{}, err
	}
	c.cfgs[region] = cfg
	return cfg, nil
}

func taskDefinitionsInRegion(taskDefinitions []TaskDefinition, region string) []TaskDefinition {
	var result []TaskDefinition
	for _, taskDefinition := range taskDefinitions {
		if taskDefinition.Region == region {
			result = append(result, taskDefinition)
		}
	}
	return result
}

type ecsAPI interface {
	ListTaskDefinitions(ctx context.Context, input *awsecs.ListTaskDefinitionsInput, optFns ...func(*awsecs.Options)) (*awsecs.ListTaskDefinitionsOutput, error)
	DescribeTaskDefinition(ctx context.Context, input *awsecs.DescribeTaskDefinitionInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeTaskDefinitionOutput, error)
}

type awsInventoryClient struct {
	region string
	ecs    ecsAPI
}

func (c awsInventoryClient) ListTaskDefinitions(ctx context.Context, region string) ([]TaskDefinition, error) {
	arns, err := c.listActiveTaskDefinitionARNs(ctx)
	if err != nil {
		return nil, err
	}
	return c.describeTaskDefinitions(ctx, region, arns)
}

func (c awsInventoryClient) listActiveTaskDefinitionARNs(ctx context.Context) ([]string, error) {
	var arns []string
	var nextToken *string
	for {
		page, err := c.ecs.ListTaskDefinitions(ctx, &awsecs.ListTaskDefinitionsInput{
			MaxResults: aws.Int32(ecsListPageSize),
			NextToken:  nextToken,
			Status:     types.TaskDefinitionStatusActive,
		})
		if err != nil {
			return nil, fmt.Errorf("list task definitions: %w", err)
		}
		arns = append(arns, page.TaskDefinitionArns...)
		if page.NextToken == nil || *page.NextToken == "" {
			break
		}
		nextToken = page.NextToken
	}
	return arns, nil
}

func (c awsInventoryClient) describeTaskDefinitions(ctx context.Context, region string, arns []string) ([]TaskDefinition, error) {
	if len(arns) == 0 {
		return nil, nil
	}
	taskDefinitions := make([]TaskDefinition, 0, len(arns))
	seen := make(map[string]struct{}, len(arns))
	for _, arn := range arns {
		arn = strings.TrimSpace(arn)
		if arn == "" {
			continue
		}
		if _, ok := seen[arn]; ok {
			continue
		}
		seen[arn] = struct{}{}
		describe, err := c.ecs.DescribeTaskDefinition(ctx, &awsecs.DescribeTaskDefinitionInput{
			TaskDefinition: aws.String(arn),
			Include:        []types.TaskDefinitionField{types.TaskDefinitionFieldTags},
		})
		if err != nil {
			return nil, fmt.Errorf("describe task definition %s: %w", arn, err)
		}
		if describe.TaskDefinition == nil {
			continue
		}
		converted := convertTaskDefinition(region, *describe.TaskDefinition, describe.Tags)
		if converted.Arn != "" && converted.Arn != arn {
			if _, ok := seen[converted.Arn]; ok {
				continue
			}
			seen[converted.Arn] = struct{}{}
		}
		taskDefinitions = append(taskDefinitions, converted)
	}
	return taskDefinitions, nil
}

func latestTaskDefinitionARNs(arns []string) []string {
	type familyLatest struct {
		arn      string
		revision int64
	}
	byFamily := map[string]familyLatest{}
	var passthrough []string
	for _, arn := range arns {
		arn = strings.TrimSpace(arn)
		if arn == "" {
			continue
		}
		familyKey, revision, ok := parseTaskDefinitionARN(arn)
		if !ok {
			passthrough = append(passthrough, arn)
			continue
		}
		current, exists := byFamily[familyKey]
		if !exists || revision > current.revision {
			byFamily[familyKey] = familyLatest{arn: arn, revision: revision}
		}
	}
	result := make([]string, 0, len(byFamily)+len(passthrough))
	for _, latest := range byFamily {
		result = append(result, latest.arn)
	}
	result = append(result, passthrough...)
	return uniqueSortedStrings(result)
}

// parseTaskDefinitionARN extracts the family prefix and numeric revision from
// an ECS task definition ARN (for example
// arn:aws:ecs:us-east-1:123:task-definition/api:7 ->
// ("arn:aws:ecs:us-east-1:123:task-definition/api", 7, true)).
func parseTaskDefinitionARN(arn string) (familyKey string, revision int64, ok bool) {
	const marker = ":task-definition/"
	idx := strings.LastIndex(arn, marker)
	if idx == -1 {
		return "", 0, false
	}
	afterMarker := idx + len(marker)
	colon := strings.LastIndex(arn, ":")
	if colon <= afterMarker || colon == len(arn)-1 {
		return "", 0, false
	}
	rev, err := strconv.ParseInt(arn[colon+1:], 10, 64)
	if err != nil || rev < 0 {
		return "", 0, false
	}
	return arn[:colon], rev, true
}

func convertTaskDefinition(region string, taskDefinition types.TaskDefinition, tags []types.Tag) TaskDefinition {
	converted := TaskDefinition{
		Region:           region,
		Arn:              aws.ToString(taskDefinition.TaskDefinitionArn),
		Family:           aws.ToString(taskDefinition.Family),
		Revision:         taskDefinition.Revision,
		Status:           string(taskDefinition.Status),
		Tags:             convertTags(tags),
		NetworkMode:      string(taskDefinition.NetworkMode),
		ExecutionRoleArn: aws.ToString(taskDefinition.ExecutionRoleArn),
		TaskRoleArn:      aws.ToString(taskDefinition.TaskRoleArn),
	}
	for _, compatibility := range taskDefinition.RequiresCompatibilities {
		converted.RequiresCompatibilities = append(converted.RequiresCompatibilities, string(compatibility))
	}
	for _, container := range taskDefinition.ContainerDefinitions {
		converted.Containers = append(converted.Containers, convertContainerDefinition(container))
	}
	return converted
}

func convertTags(tags []types.Tag) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	converted := make(map[string]string, len(tags))
	for _, tag := range tags {
		key := aws.ToString(tag.Key)
		if key == "" {
			continue
		}
		converted[key] = aws.ToString(tag.Value)
	}
	if len(converted) == 0 {
		return nil
	}
	return converted
}

func convertContainerDefinition(container types.ContainerDefinition) ContainerDefinition {
	converted := ContainerDefinition{
		Name:                   aws.ToString(container.Name),
		Image:                  aws.ToString(container.Image),
		Essential:              aws.ToBool(container.Essential),
		Privileged:             aws.ToBool(container.Privileged),
		ReadonlyRootFilesystem: aws.ToBool(container.ReadonlyRootFilesystem),
		User:                   aws.ToString(container.User),
		DockerSecurityOptions:  append([]string(nil), container.DockerSecurityOptions...),
	}
	if container.LinuxParameters != nil {
		converted.InitProcessEnabled = container.LinuxParameters.InitProcessEnabled
		if container.LinuxParameters.Capabilities != nil {
			converted.CapabilitiesAdd = append([]string(nil), container.LinuxParameters.Capabilities.Add...)
			converted.CapabilitiesDrop = append([]string(nil), container.LinuxParameters.Capabilities.Drop...)
		}
	}
	if container.LogConfiguration != nil {
		converted.LogDriver = string(container.LogConfiguration.LogDriver)
	}
	if container.RepositoryCredentials != nil {
		converted.RepositoryCredentialsSecretARN = aws.ToString(container.RepositoryCredentials.CredentialsParameter)
	}
	for _, port := range container.PortMappings {
		converted.PortMappings = append(converted.PortMappings, PortMapping{
			ContainerPort: aws.ToInt32(port.ContainerPort),
			HostPort:      aws.ToInt32(port.HostPort),
			Protocol:      string(port.Protocol),
		})
	}
	for _, secret := range container.Secrets {
		converted.Secrets = append(converted.Secrets, SecretRef{
			Name:      aws.ToString(secret.Name),
			ValueFrom: aws.ToString(secret.ValueFrom),
		})
	}
	for _, envFile := range container.EnvironmentFiles {
		converted.EnvironmentFiles = append(converted.EnvironmentFiles, EnvironmentFileRef{
			Type:  string(envFile.Type),
			Value: aws.ToString(envFile.Value),
		})
	}
	return converted
}
