package ecs

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

const (
	ecsListPageSize                   int32 = 100
	maxDescribeServicesBatch                = 10
	maxDescribeTasksBatch                   = 100
	maxDescribeNetworkInterfacesBatch       = 200
	maxDescribeSecurityGroupsBatch          = 200
)

type ecsRuntimeAPI interface {
	ListClusters(ctx context.Context, input *awsecs.ListClustersInput, optFns ...func(*awsecs.Options)) (*awsecs.ListClustersOutput, error)
	ListServices(ctx context.Context, input *awsecs.ListServicesInput, optFns ...func(*awsecs.Options)) (*awsecs.ListServicesOutput, error)
	DescribeServices(ctx context.Context, input *awsecs.DescribeServicesInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeServicesOutput, error)
	ListTasks(ctx context.Context, input *awsecs.ListTasksInput, optFns ...func(*awsecs.Options)) (*awsecs.ListTasksOutput, error)
	DescribeTasks(ctx context.Context, input *awsecs.DescribeTasksInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeTasksOutput, error)
}

type elbAPI interface {
	DescribeTargetGroups(ctx context.Context, input *elbv2.DescribeTargetGroupsInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeTargetGroupsOutput, error)
	DescribeLoadBalancers(ctx context.Context, input *elbv2.DescribeLoadBalancersInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error)
}

type ec2API interface {
	DescribeNetworkInterfaces(ctx context.Context, input *awsec2.DescribeNetworkInterfacesInput, optFns ...func(*awsec2.Options)) (*awsec2.DescribeNetworkInterfacesOutput, error)
	DescribeSecurityGroups(ctx context.Context, input *awsec2.DescribeSecurityGroupsInput, optFns ...func(*awsec2.Options)) (*awsec2.DescribeSecurityGroupsOutput, error)
}

type clusterRuntimeSnapshot struct {
	Cluster  string
	Services []ecstypes.Service
	Tasks    []ecstypes.Task
}

type regionRuntimeSnapshot struct {
	Clusters []clusterRuntimeSnapshot
}

type awsRuntimeClient struct {
	ecs ecsRuntimeAPI
}

func (c awsRuntimeClient) CollectRuntimeSignals(ctx context.Context, region string) ([]RuntimeSignal, error) {
	snapshot, err := c.collectRegionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return runtimeSignalsFromSnapshot(snapshot), nil
}

func (c awsRuntimeClient) collectRegionSnapshot(ctx context.Context) (regionRuntimeSnapshot, error) {
	clusters, err := c.listClusters(ctx)
	if err != nil {
		return regionRuntimeSnapshot{}, err
	}
	snapshot := regionRuntimeSnapshot{
		Clusters: make([]clusterRuntimeSnapshot, 0, len(clusters)),
	}
	for _, cluster := range clusters {
		services, err := c.listServices(ctx, cluster)
		if err != nil {
			return regionRuntimeSnapshot{}, err
		}
		tasks, err := c.listRunningTasks(ctx, cluster)
		if err != nil {
			return regionRuntimeSnapshot{}, err
		}
		snapshot.Clusters = append(snapshot.Clusters, clusterRuntimeSnapshot{
			Cluster:  cluster,
			Services: services,
			Tasks:    tasks,
		})
	}
	return snapshot, nil
}

func isInactiveECSStatus(status *string) bool {
	return strings.EqualFold(strings.TrimSpace(aws.ToString(status)), "INACTIVE")
}

func referencedTaskDefinitionARNs(snapshot regionRuntimeSnapshot) []string {
	var arns []string
	for _, cluster := range snapshot.Clusters {
		for _, service := range cluster.Services {
			if isInactiveECSStatus(service.Status) {
				continue
			}
			arns = append(arns, aws.ToString(service.TaskDefinition))
			for _, deployment := range service.Deployments {
				if isInactiveECSStatus(deployment.Status) {
					continue
				}
				arns = append(arns, aws.ToString(deployment.TaskDefinition))
			}
			for _, taskSet := range service.TaskSets {
				if isInactiveECSStatus(taskSet.Status) {
					continue
				}
				arns = append(arns, aws.ToString(taskSet.TaskDefinition))
			}
		}
		for _, task := range cluster.Tasks {
			arns = append(arns, aws.ToString(task.TaskDefinitionArn))
		}
	}
	return uniqueSortedStrings(arns)
}

func runtimeSignalsFromSnapshot(snapshot regionRuntimeSnapshot) []RuntimeSignal {
	var signals []RuntimeSignal
	for _, cluster := range snapshot.Clusters {
		for _, service := range cluster.Services {
			if isInactiveECSStatus(service.Status) {
				continue
			}
			serviceName := aws.ToString(service.ServiceName)
			seenTaskDefs := map[string]struct{}{}
			if td := aws.ToString(service.TaskDefinition); td != "" {
				seenTaskDefs[td] = struct{}{}
				signals = append(signals, RuntimeSignal{
					TaskDefinitionArn: td,
					Source:            RuntimeSourceService,
					Cluster:           cluster.Cluster,
					Service:           serviceName,
					DesiredCount:      service.DesiredCount,
					RunningCount:      service.RunningCount,
				})
			}
			for _, deployment := range service.Deployments {
				if isInactiveECSStatus(deployment.Status) {
					continue
				}
				td := aws.ToString(deployment.TaskDefinition)
				if td == "" {
					continue
				}
				if _, ok := seenTaskDefs[td]; ok {
					continue
				}
				seenTaskDefs[td] = struct{}{}
				signals = append(signals, RuntimeSignal{
					TaskDefinitionArn: td,
					Source:            RuntimeSourceService,
					Cluster:           cluster.Cluster,
					Service:           serviceName,
					DesiredCount:      deployment.DesiredCount,
					RunningCount:      deployment.RunningCount,
				})
			}
			for _, taskSet := range service.TaskSets {
				if isInactiveECSStatus(taskSet.Status) {
					continue
				}
				td := aws.ToString(taskSet.TaskDefinition)
				if td == "" {
					continue
				}
				if _, ok := seenTaskDefs[td]; ok {
					continue
				}
				seenTaskDefs[td] = struct{}{}
				signals = append(signals, RuntimeSignal{
					TaskDefinitionArn: td,
					Source:            RuntimeSourceService,
					Cluster:           cluster.Cluster,
					Service:           serviceName,
					DesiredCount:      taskSet.ComputedDesiredCount,
					RunningCount:      taskSet.RunningCount,
				})
			}
		}
		for _, task := range cluster.Tasks {
			if aws.ToString(task.TaskDefinitionArn) == "" {
				continue
			}
			signals = append(signals, RuntimeSignal{
				TaskDefinitionArn: aws.ToString(task.TaskDefinitionArn),
				Source:            RuntimeSourceStandaloneTask,
				Cluster:           cluster.Cluster,
				TaskArn:           aws.ToString(task.TaskArn),
			})
		}
	}
	return signals
}

func (c awsRuntimeClient) listClusters(ctx context.Context) ([]string, error) {
	var clusters []string
	var nextToken *string
	for {
		out, err := c.ecs.ListClusters(ctx, &awsecs.ListClustersInput{
			MaxResults: aws.Int32(ecsListPageSize),
			NextToken:  nextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("list ECS clusters: %w", err)
		}
		clusters = append(clusters, out.ClusterArns...)
		if out.NextToken == nil || *out.NextToken == "" {
			return clusters, nil
		}
		nextToken = out.NextToken
	}
}

func (c awsRuntimeClient) listServices(ctx context.Context, cluster string) ([]ecstypes.Service, error) {
	var serviceARNs []string
	var nextToken *string
	for {
		out, err := c.ecs.ListServices(ctx, &awsecs.ListServicesInput{
			Cluster:    aws.String(cluster),
			MaxResults: aws.Int32(ecsListPageSize),
			NextToken:  nextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("list ECS services in %s: %w", cluster, err)
		}
		serviceARNs = append(serviceARNs, out.ServiceArns...)
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		nextToken = out.NextToken
	}
	if len(serviceARNs) == 0 {
		return nil, nil
	}
	services := make([]ecstypes.Service, 0, len(serviceARNs))
	for _, batch := range chunkStrings(serviceARNs, maxDescribeServicesBatch) {
		out, err := c.ecs.DescribeServices(ctx, &awsecs.DescribeServicesInput{Cluster: aws.String(cluster), Services: batch})
		if err != nil {
			return nil, fmt.Errorf("describe ECS services in %s: %w", cluster, err)
		}
		services = append(services, out.Services...)
	}
	return services, nil
}

func (c awsRuntimeClient) listRunningTasks(ctx context.Context, cluster string) ([]ecstypes.Task, error) {
	var taskARNs []string
	var nextToken *string
	for {
		out, err := c.ecs.ListTasks(ctx, &awsecs.ListTasksInput{
			Cluster:       aws.String(cluster),
			DesiredStatus: ecstypes.DesiredStatusRunning,
			MaxResults:    aws.Int32(ecsListPageSize),
			NextToken:     nextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("list running ECS tasks in %s: %w", cluster, err)
		}
		taskARNs = append(taskARNs, out.TaskArns...)
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		nextToken = out.NextToken
	}
	if len(taskARNs) == 0 {
		return nil, nil
	}
	tasks := make([]ecstypes.Task, 0, len(taskARNs))
	for _, batch := range chunkStrings(taskARNs, maxDescribeTasksBatch) {
		out, err := c.ecs.DescribeTasks(ctx, &awsecs.DescribeTasksInput{Cluster: aws.String(cluster), Tasks: batch})
		if err != nil {
			return nil, fmt.Errorf("describe running ECS tasks in %s: %w", cluster, err)
		}
		tasks = append(tasks, out.Tasks...)
	}
	return tasks, nil
}

type awsExposureClient struct {
	ecs ecsRuntimeAPI
	elb elbAPI
	ec2 ec2API
}

func (c awsExposureClient) CollectExposureGraph(ctx context.Context, region string, taskDefinitions []TaskDefinition) (ExposureGraph, error) {
	snapshot, err := (awsRuntimeClient{ecs: c.ecs}).collectRegionSnapshot(ctx)
	if err != nil {
		return ExposureGraph{Ports: taskDefinitionPorts(taskDefinitions)}, err
	}
	return c.collectExposureGraphFromSnapshot(ctx, snapshot, taskDefinitions)
}

func (c awsExposureClient) collectExposureGraphFromSnapshot(ctx context.Context, snapshot regionRuntimeSnapshot, taskDefinitions []TaskDefinition) (ExposureGraph, error) {
	graph := ExposureGraph{Ports: taskDefinitionPorts(taskDefinitions)}
	taskDefinitionNames := taskDefinitionNamesByARN(taskDefinitions)

	var eniIDs []string
	for _, cluster := range snapshot.Clusters {
		for _, service := range cluster.Services {
			if isInactiveECSStatus(service.Status) {
				continue
			}
			serviceName := aws.ToString(service.ServiceName)
			serviceTargetGroups := targetGroupARNs(service.LoadBalancers)
			seenTaskDefs := map[string]struct{}{}
			addServiceExposure := func(tdARN string, lbs []ecstypes.LoadBalancer) {
				name := taskDefinitionNames[tdARN]
				if name == "" {
					return
				}
				if _, ok := seenTaskDefs[tdARN]; ok {
					return
				}
				seenTaskDefs[tdARN] = struct{}{}
				tgs := targetGroupARNs(lbs)
				if len(tgs) == 0 {
					tgs = append([]string(nil), serviceTargetGroups...)
				}
				graph.Services = append(graph.Services, ECSServiceExposure{
					Name:               serviceName,
					Cluster:            cluster.Cluster,
					TaskDefinitionName: name,
					TargetGroups:       tgs,
				})
			}
			addServiceExposure(aws.ToString(service.TaskDefinition), service.LoadBalancers)
			for _, deployment := range service.Deployments {
				if isInactiveECSStatus(deployment.Status) {
					continue
				}
				addServiceExposure(aws.ToString(deployment.TaskDefinition), service.LoadBalancers)
			}
			for _, taskSet := range service.TaskSets {
				if isInactiveECSStatus(taskSet.Status) {
					continue
				}
				addServiceExposure(aws.ToString(taskSet.TaskDefinition), taskSet.LoadBalancers)
			}
		}
		for _, task := range cluster.Tasks {
			name := taskDefinitionNames[aws.ToString(task.TaskDefinitionArn)]
			if name == "" {
				continue
			}
			eni := taskENI(task)
			graph.Tasks = append(graph.Tasks, RunningTaskExposure{
				TaskArn:            aws.ToString(task.TaskArn),
				TaskDefinitionName: name,
				ENI:                eni,
			})
			if eni != "" {
				eniIDs = append(eniIDs, eni)
			}
		}
	}

	if err := c.addLoadBalancers(ctx, &graph); err != nil {
		return graph, err
	}
	if err := c.addNetworkInterfaces(ctx, &graph, eniIDs); err != nil {
		return graph, err
	}
	return graph, nil
}

func targetGroupARNs(loadBalancers []ecstypes.LoadBalancer) []string {
	var arns []string
	for _, lb := range loadBalancers {
		if arn := aws.ToString(lb.TargetGroupArn); arn != "" {
			arns = append(arns, arn)
		}
	}
	return arns
}

func (c awsExposureClient) addLoadBalancers(ctx context.Context, graph *ExposureGraph) error {
	hasTargetGroups := false
	for _, service := range graph.Services {
		if len(service.TargetGroups) > 0 {
			hasTargetGroups = true
			break
		}
	}
	if !hasTargetGroups {
		return nil
	}

	var targetGroups []elbtypes.TargetGroup
	var tgMarker *string
	for {
		tgOut, err := c.elb.DescribeTargetGroups(ctx, &elbv2.DescribeTargetGroupsInput{Marker: tgMarker})
		if err != nil {
			return fmt.Errorf("describe target groups: %w", err)
		}
		targetGroups = append(targetGroups, tgOut.TargetGroups...)
		if tgOut.NextMarker == nil || *tgOut.NextMarker == "" {
			break
		}
		tgMarker = tgOut.NextMarker
	}

	lbs := map[string]elbtypes.LoadBalancer{}
	var lbMarker *string
	for {
		lbOut, err := c.elb.DescribeLoadBalancers(ctx, &elbv2.DescribeLoadBalancersInput{Marker: lbMarker})
		if err != nil {
			return fmt.Errorf("describe load balancers: %w", err)
		}
		for _, lb := range lbOut.LoadBalancers {
			lbs[aws.ToString(lb.LoadBalancerArn)] = lb
		}
		if lbOut.NextMarker == nil || *lbOut.NextMarker == "" {
			break
		}
		lbMarker = lbOut.NextMarker
	}

	for _, tg := range targetGroups {
		for _, lbArn := range tg.LoadBalancerArns {
			lb := lbs[lbArn]
			graph.LoadBalancers = append(graph.LoadBalancers, LoadBalancerExposure{
				Name:        aws.ToString(lb.LoadBalancerName),
				Scheme:      string(lb.Scheme),
				TargetGroup: aws.ToString(tg.TargetGroupArn),
			})
		}
	}
	return nil
}

func (c awsExposureClient) addNetworkInterfaces(ctx context.Context, graph *ExposureGraph, eniIDs []string) error {
	uniqueENIs := uniqueSortedStrings(eniIDs)
	if len(uniqueENIs) == 0 {
		return nil
	}
	tasksByENI := make(map[string][]int, len(graph.Tasks))
	for i, task := range graph.Tasks {
		if task.ENI != "" {
			tasksByENI[task.ENI] = append(tasksByENI[task.ENI], i)
		}
	}
	var rawSecurityGroupIDs []string
	for _, batch := range chunkStrings(uniqueENIs, maxDescribeNetworkInterfacesBatch) {
		eniOut, err := c.ec2.DescribeNetworkInterfaces(ctx, &awsec2.DescribeNetworkInterfacesInput{NetworkInterfaceIds: batch})
		if err != nil {
			return fmt.Errorf("describe network interfaces: %w", err)
		}
		for _, eni := range eniOut.NetworkInterfaces {
			id := aws.ToString(eni.NetworkInterfaceId)
			for _, taskIdx := range tasksByENI[id] {
				if eni.Association != nil {
					graph.Tasks[taskIdx].PublicIP = aws.ToString(eni.Association.PublicIp)
				}
				for _, group := range eni.Groups {
					groupID := aws.ToString(group.GroupId)
					graph.Tasks[taskIdx].SecurityGroups = append(graph.Tasks[taskIdx].SecurityGroups, groupID)
					rawSecurityGroupIDs = append(rawSecurityGroupIDs, groupID)
				}
			}
		}
	}
	ids := uniqueSortedStrings(rawSecurityGroupIDs)
	if len(ids) == 0 {
		return nil
	}
	for _, batch := range chunkStrings(ids, maxDescribeSecurityGroupsBatch) {
		sgOut, err := c.ec2.DescribeSecurityGroups(ctx, &awsec2.DescribeSecurityGroupsInput{GroupIds: batch})
		if err != nil {
			return fmt.Errorf("describe security groups: %w", err)
		}
		for _, group := range sgOut.SecurityGroups {
			graph.SecurityGroups = append(graph.SecurityGroups, convertSecurityGroup(group))
		}
	}
	return nil
}

func chunkStrings(values []string, size int) [][]string {
	if len(values) == 0 || size <= 0 {
		return nil
	}
	chunks := make([][]string, 0, (len(values)+size-1)/size)
	for start := 0; start < len(values); start += size {
		end := start + size
		if end > len(values) {
			end = len(values)
		}
		chunks = append(chunks, values[start:end])
	}
	return chunks
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func taskDefinitionNamesByARN(taskDefinitions []TaskDefinition) map[string]string {
	result := map[string]string{}
	for _, taskDefinition := range taskDefinitions {
		result[taskDefinition.Arn] = taskDefinitionName(taskDefinition)
	}
	return result
}

func taskDefinitionPorts(taskDefinitions []TaskDefinition) map[string][]PortMapping {
	result := map[string][]PortMapping{}
	for _, taskDefinition := range taskDefinitions {
		taskDefinitionName := taskDefinitionName(taskDefinition)
		for _, container := range taskDefinition.Containers {
			name := container.Name
			if name == "" {
				name = "container"
			}
			result[taskDefinitionName+"/"+name] = append([]PortMapping(nil), container.PortMappings...)
		}
	}
	return result
}

func taskENI(task ecstypes.Task) string {
	for _, attachment := range task.Attachments {
		if aws.ToString(attachment.Type) != "ElasticNetworkInterface" {
			continue
		}
		for _, detail := range attachment.Details {
			if aws.ToString(detail.Name) == "networkInterfaceId" {
				return aws.ToString(detail.Value)
			}
		}
	}
	return ""
}

func convertSecurityGroup(group ec2types.SecurityGroup) SecurityGroupExposure {
	converted := SecurityGroupExposure{ID: aws.ToString(group.GroupId)}
	for _, permission := range group.IpPermissions {
		for _, ipRange := range permission.IpRanges {
			converted.Ingress = append(converted.Ingress, IngressRule{
				CIDR:     aws.ToString(ipRange.CidrIp),
				Protocol: aws.ToString(permission.IpProtocol),
				FromPort: aws.ToInt32(permission.FromPort),
				ToPort:   aws.ToInt32(permission.ToPort),
			})
		}
		for _, ipRange := range permission.Ipv6Ranges {
			converted.Ingress = append(converted.Ingress, IngressRule{
				CIDR:     aws.ToString(ipRange.CidrIpv6),
				Protocol: aws.ToString(permission.IpProtocol),
				FromPort: aws.ToInt32(permission.FromPort),
				ToPort:   aws.ToInt32(permission.ToPort),
			})
		}
	}
	return converted
}
