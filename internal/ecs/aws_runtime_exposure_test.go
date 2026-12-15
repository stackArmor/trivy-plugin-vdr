package ecs

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
)

func TestAWSRuntimeClientCollectsServiceAndRunningTaskSignals(t *testing.T) {
	ecsAPI := &fakeRuntimeECSAPI{
		clusters: []string{"arn:aws:ecs:us-east-1:123:cluster/prod"},
		services: []ecstypes.Service{{
			ClusterArn:     stringPtr("arn:aws:ecs:us-east-1:123:cluster/prod"),
			ServiceName:    stringPtr("api"),
			TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
			DesiredCount:   2,
			RunningCount:   1,
		}},
		tasks: []ecstypes.Task{{
			TaskArn:           stringPtr("arn:aws:ecs:us-east-1:123:task/prod/abc"),
			TaskDefinitionArn: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
		}},
	}
	client := awsRuntimeClient{ecs: ecsAPI}

	got, err := client.CollectRuntimeSignals(context.Background(), "us-east-1")
	if err != nil {
		t.Fatalf("CollectRuntimeSignals returned error: %v", err)
	}

	want := []RuntimeSignal{
		{
			TaskDefinitionArn: "arn:aws:ecs:us-east-1:123:task-definition/api:7",
			Source:            RuntimeSourceService,
			Cluster:           "arn:aws:ecs:us-east-1:123:cluster/prod",
			Service:           "api",
			DesiredCount:      2,
			RunningCount:      1,
		},
		{
			TaskDefinitionArn: "arn:aws:ecs:us-east-1:123:task-definition/api:7",
			Source:            RuntimeSourceStandaloneTask,
			Cluster:           "arn:aws:ecs:us-east-1:123:cluster/prod",
			TaskArn:           "arn:aws:ecs:us-east-1:123:task/prod/abc",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("signals = %#v, want %#v", got, want)
	}
}

func TestAWSExposureClientBuildsLoadBalancerAndENIGraph(t *testing.T) {
	ecsAPI := &fakeRuntimeECSAPI{
		clusters: []string{"arn:aws:ecs:us-east-1:123:cluster/prod"},
		services: []ecstypes.Service{{
			ClusterArn:     stringPtr("arn:aws:ecs:us-east-1:123:cluster/prod"),
			ServiceName:    stringPtr("api"),
			TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
			LoadBalancers: []ecstypes.LoadBalancer{{
				TargetGroupArn: stringPtr("tg-api"),
			}},
		}},
		tasks: []ecstypes.Task{{
			TaskArn:           stringPtr("arn:aws:ecs:us-east-1:123:task/prod/abc"),
			TaskDefinitionArn: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
			Attachments: []ecstypes.Attachment{{
				Type: stringPtr("ElasticNetworkInterface"),
				Details: []ecstypes.KeyValuePair{{
					Name:  stringPtr("networkInterfaceId"),
					Value: stringPtr("eni-123"),
				}},
			}},
		}},
	}
	graphClient := awsExposureClient{
		ecs: ecsAPI,
		elb: &fakeELBAPI{
			targetGroups: []elbtypes.TargetGroup{{
				TargetGroupArn:   stringPtr("tg-api"),
				LoadBalancerArns: []string{"lb-public"},
			}},
			loadBalancers: []elbtypes.LoadBalancer{{
				LoadBalancerArn:  stringPtr("lb-public"),
				LoadBalancerName: stringPtr("app-public"),
				Scheme:           elbtypes.LoadBalancerSchemeEnumInternetFacing,
			}},
		},
		ec2: &fakeEC2API{
			networkInterfaces: []ec2types.NetworkInterface{{
				NetworkInterfaceId: stringPtr("eni-123"),
				Association:        &ec2types.NetworkInterfaceAssociation{PublicIp: stringPtr("203.0.113.10")},
				Groups:             []ec2types.GroupIdentifier{{GroupId: stringPtr("sg-123")}},
			}},
			securityGroups: []ec2types.SecurityGroup{{
				GroupId: stringPtr("sg-123"),
				IpPermissions: []ec2types.IpPermission{{
					IpProtocol: aws.String("tcp"),
					FromPort:   int32Ptr(443),
					ToPort:     int32Ptr(443),
					IpRanges:   []ec2types.IpRange{{CidrIp: stringPtr("0.0.0.0/0")}},
				}},
			}},
		},
	}

	got, err := graphClient.CollectExposureGraph(context.Background(), "us-east-1", []TaskDefinition{{
		Arn:      "arn:aws:ecs:us-east-1:123:task-definition/api:7",
		Family:   "api",
		Revision: 7,
		Containers: []ContainerDefinition{{
			Name:         "api",
			PortMappings: []PortMapping{{ContainerPort: 443, Protocol: "tcp"}},
		}},
	}})
	if err != nil {
		t.Fatalf("CollectExposureGraph returned error: %v", err)
	}
	if len(got.Services) != 1 || got.Services[0].TargetGroups[0] != "tg-api" {
		t.Fatalf("Services = %#v", got.Services)
	}
	if len(got.LoadBalancers) != 1 || got.LoadBalancers[0].Scheme != "internet-facing" {
		t.Fatalf("LoadBalancers = %#v", got.LoadBalancers)
	}
	if len(got.Tasks) != 1 || got.Tasks[0].PublicIP != "203.0.113.10" || got.Tasks[0].SecurityGroups[0] != "sg-123" {
		t.Fatalf("Tasks = %#v", got.Tasks)
	}
	if len(got.SecurityGroups) != 1 || got.SecurityGroups[0].Ingress[0].CIDR != "0.0.0.0/0" {
		t.Fatalf("SecurityGroups = %#v", got.SecurityGroups)
	}
	if len(got.Ports["api:7/api"]) != 1 {
		t.Fatalf("Ports = %#v", got.Ports)
	}
}

func TestAWSRuntimeClientBatchesDescribeServicesAndDescribeTasks(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	services := make([]ecstypes.Service, 25)
	for i := range services {
		name := fmt.Sprintf("svc-%02d", i)
		services[i] = ecstypes.Service{
			ClusterArn:     stringPtr(cluster),
			ServiceArn:     stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:service/prod/%s", name)),
			ServiceName:    stringPtr(name),
			TaskDefinition: stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:task-definition/%s:1", name)),
			DesiredCount:   1,
			RunningCount:   1,
		}
	}
	tasks := make([]ecstypes.Task, 205)
	for i := range tasks {
		tasks[i] = ecstypes.Task{
			TaskArn:           stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:task/prod/task-%03d", i)),
			TaskDefinitionArn: stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:task-definition/job-%03d:1", i)),
		}
	}

	ecsAPI := &fakeRuntimeECSAPI{
		clusters: []string{cluster},
		services: services,
		tasks:    tasks,
	}
	client := awsRuntimeClient{ecs: ecsAPI}

	got, err := client.CollectRuntimeSignals(context.Background(), "us-east-1")
	if err != nil {
		t.Fatalf("CollectRuntimeSignals returned error: %v", err)
	}
	if len(got) != len(services)+len(tasks) {
		t.Fatalf("signals = %d, want %d", len(got), len(services)+len(tasks))
	}
	if !reflect.DeepEqual(ecsAPI.describeServiceBatches, []int{10, 10, 5}) {
		t.Fatalf("DescribeServices batch sizes = %v, want [10 10 5]", ecsAPI.describeServiceBatches)
	}
	if !reflect.DeepEqual(ecsAPI.describeTaskBatches, []int{100, 100, 5}) {
		t.Fatalf("DescribeTasks batch sizes = %v, want [100 100 5]", ecsAPI.describeTaskBatches)
	}
}

func TestAWSRuntimeClientIncludesActiveDeploymentsAndTaskSetsAndSkipsInactive(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	ecsAPI := &fakeRuntimeECSAPI{
		clusters: []string{cluster},
		services: []ecstypes.Service{
			{
				ClusterArn:     stringPtr(cluster),
				ServiceName:    stringPtr("rolling"),
				Status:         stringPtr("ACTIVE"),
				TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:8"),
				DesiredCount:   2,
				RunningCount:   0,
				Deployments: []ecstypes.Deployment{
					{
						Status:         stringPtr("PRIMARY"),
						TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:8"),
						DesiredCount:   2,
						RunningCount:   0,
					},
					{
						Status:         stringPtr("ACTIVE"),
						TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
						DesiredCount:   2,
						RunningCount:   2,
					},
					{
						Status:         stringPtr("INACTIVE"),
						TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:6"),
					},
				},
			},
			{
				ClusterArn:  stringPtr(cluster),
				ServiceName: stringPtr("bluegreen"),
				Status:      stringPtr("ACTIVE"),
				TaskSets: []ecstypes.TaskSet{
					{
						Status:               stringPtr("PRIMARY"),
						TaskDefinition:       stringPtr("arn:aws:ecs:us-east-1:123:task-definition/web:10"),
						ComputedDesiredCount: 1,
						RunningCount:         1,
					},
					{
						Status:         stringPtr("INACTIVE"),
						TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/web:9"),
					},
				},
			},
			{
				ClusterArn:     stringPtr(cluster),
				ServiceName:    stringPtr("deleted"),
				Status:         stringPtr("INACTIVE"),
				TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/old:1"),
			},
		},
	}

	got, err := (awsRuntimeClient{ecs: ecsAPI}).CollectRuntimeSignals(context.Background(), "us-east-1")
	if err != nil {
		t.Fatalf("CollectRuntimeSignals returned error: %v", err)
	}
	wantARNs := []string{
		"arn:aws:ecs:us-east-1:123:task-definition/api:8",
		"arn:aws:ecs:us-east-1:123:task-definition/api:7",
		"arn:aws:ecs:us-east-1:123:task-definition/web:10",
	}
	var gotARNs []string
	for _, s := range got {
		gotARNs = append(gotARNs, s.TaskDefinitionArn)
	}
	if !reflect.DeepEqual(gotARNs, wantARNs) {
		t.Fatalf("signal ARNs = %v, want %v", gotARNs, wantARNs)
	}
}

func TestAWSExposureClientBatchesAndPaginatesLargeClusters(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	services := make([]ecstypes.Service, 12)
	taskDefs := make([]TaskDefinition, 0, 12)
	for i := range services {
		name := fmt.Sprintf("svc-%02d", i)
		arn := fmt.Sprintf("arn:aws:ecs:us-east-1:123:task-definition/%s:1", name)
		services[i] = ecstypes.Service{
			ClusterArn:     stringPtr(cluster),
			ServiceArn:     stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:service/prod/%s", name)),
			ServiceName:    stringPtr(name),
			TaskDefinition: stringPtr(arn),
			LoadBalancers:  []ecstypes.LoadBalancer{{TargetGroupArn: stringPtr(fmt.Sprintf("tg-%02d", i))}},
		}
		taskDefs = append(taskDefs, TaskDefinition{
			Region:   "us-east-1",
			Arn:      arn,
			Family:   name,
			Revision: 1,
			Containers: []ContainerDefinition{{
				Name:         name,
				PortMappings: []PortMapping{{ContainerPort: 443, Protocol: "tcp"}},
			}},
		})
	}
	tasks := make([]ecstypes.Task, 205)
	enis := make([]ec2types.NetworkInterface, 205)
	sgs := make([]ec2types.SecurityGroup, 205)
	for i := range tasks {
		eniID := fmt.Sprintf("eni-%03d", i)
		sgID := fmt.Sprintf("sg-%03d", i)
		tasks[i] = ecstypes.Task{
			TaskArn:           stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:task/prod/task-%03d", i)),
			TaskDefinitionArn: stringPtr(taskDefs[i%len(taskDefs)].Arn),
			Attachments: []ecstypes.Attachment{{
				Type:    stringPtr("ElasticNetworkInterface"),
				Details: []ecstypes.KeyValuePair{{Name: stringPtr("networkInterfaceId"), Value: stringPtr(eniID)}},
			}},
		}
		enis[i] = ec2types.NetworkInterface{
			NetworkInterfaceId: stringPtr(eniID),
			Association:        &ec2types.NetworkInterfaceAssociation{PublicIp: stringPtr("203.0.113.10")},
			Groups:             []ec2types.GroupIdentifier{{GroupId: stringPtr(sgID)}},
		}
		sgs[i] = ec2types.SecurityGroup{
			GroupId: stringPtr(sgID),
		}
	}

	ecsAPI := &fakeRuntimeECSAPI{clusters: []string{cluster}, services: services, tasks: tasks}
	elbAPI := &fakeELBAPI{
		targetGroupPages: [][]elbtypes.TargetGroup{
			{{TargetGroupArn: stringPtr("tg-00"), LoadBalancerArns: []string{"lb-0"}}},
			{{TargetGroupArn: stringPtr("tg-11"), LoadBalancerArns: []string{"lb-1"}}},
		},
		loadBalancerPages: [][]elbtypes.LoadBalancer{
			{{LoadBalancerArn: stringPtr("lb-0"), LoadBalancerName: stringPtr("pub-0"), Scheme: elbtypes.LoadBalancerSchemeEnumInternetFacing}},
			{{LoadBalancerArn: stringPtr("lb-1"), LoadBalancerName: stringPtr("pub-1"), Scheme: elbtypes.LoadBalancerSchemeEnumInternetFacing}},
		},
	}
	ec2API := &fakeEC2API{networkInterfaces: enis, securityGroups: sgs}

	got, err := (awsExposureClient{ecs: ecsAPI, elb: elbAPI, ec2: ec2API}).CollectExposureGraph(context.Background(), "us-east-1", taskDefs)
	if err != nil {
		t.Fatalf("CollectExposureGraph returned error: %v", err)
	}
	if len(got.Services) != 12 {
		t.Fatalf("Services = %d, want 12", len(got.Services))
	}
	if len(got.LoadBalancers) != 2 {
		t.Fatalf("LoadBalancers = %d, want 2 (from paginated ELB responses)", len(got.LoadBalancers))
	}
	if len(got.Tasks) != 205 || len(got.SecurityGroups) != 205 {
		t.Fatalf("Tasks=%d SecurityGroups=%d, want 205/205", len(got.Tasks), len(got.SecurityGroups))
	}
	if !reflect.DeepEqual(ecsAPI.describeServiceBatches, []int{10, 2}) {
		t.Fatalf("DescribeServices batches = %v, want [10 2]", ecsAPI.describeServiceBatches)
	}
	if !reflect.DeepEqual(ecsAPI.describeTaskBatches, []int{100, 100, 5}) {
		t.Fatalf("DescribeTasks batches = %v, want [100 100 5]", ecsAPI.describeTaskBatches)
	}
	if !reflect.DeepEqual(ec2API.describeENIBatches, []int{200, 5}) {
		t.Fatalf("DescribeNetworkInterfaces batches = %v, want [200 5]", ec2API.describeENIBatches)
	}
	if !reflect.DeepEqual(ec2API.describeSGBatches, []int{200, 5}) {
		t.Fatalf("DescribeSecurityGroups batches = %v, want [200 5]", ec2API.describeSGBatches)
	}
}

func TestAWSExposureClientSkipsELBCallsWhenNoServiceUsesTargetGroups(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	arn := "arn:aws:ecs:us-east-1:123:task-definition/worker:1"
	ecsAPI := &fakeRuntimeECSAPI{
		clusters: []string{cluster},
		services: []ecstypes.Service{{
			ClusterArn:     stringPtr(cluster),
			ServiceName:    stringPtr("worker"),
			TaskDefinition: stringPtr(arn),
		}},
	}
	elbAPI := &fakeELBAPI{failIfCalled: true}
	_, err := (awsExposureClient{ecs: ecsAPI, elb: elbAPI, ec2: &fakeEC2API{}}).CollectExposureGraph(context.Background(), "us-east-1", []TaskDefinition{{
		Region:   "us-east-1",
		Arn:      arn,
		Family:   "worker",
		Revision: 1,
	}})
	if err != nil {
		t.Fatalf("CollectExposureGraph returned error: %v", err)
	}
}

type fakeRuntimeECSAPI struct {
	clusters               []string
	services               []ecstypes.Service
	tasks                  []ecstypes.Task
	listClusterCalls       int
	listServiceCalls       int
	listTaskCalls          int
	describeServiceBatches []int
	describeTaskBatches    []int
	err                    error
}

func (f *fakeRuntimeECSAPI) ListClusters(ctx context.Context, input *awsecs.ListClustersInput, optFns ...func(*awsecs.Options)) (*awsecs.ListClustersOutput, error) {
	f.listClusterCalls++
	if f.err != nil {
		return nil, f.err
	}
	return &awsecs.ListClustersOutput{ClusterArns: append([]string(nil), f.clusters...)}, nil
}

func (f *fakeRuntimeECSAPI) ListServices(ctx context.Context, input *awsecs.ListServicesInput, optFns ...func(*awsecs.Options)) (*awsecs.ListServicesOutput, error) {
	f.listServiceCalls++
	if f.err != nil {
		return nil, f.err
	}
	arns := make([]string, len(f.services))
	for i, service := range f.services {
		arns[i] = aws.ToString(service.ServiceArn)
		if arns[i] == "" {
			arns[i] = aws.ToString(service.ServiceName)
		}
	}
	return &awsecs.ListServicesOutput{ServiceArns: arns}, nil
}

func (f *fakeRuntimeECSAPI) DescribeServices(ctx context.Context, input *awsecs.DescribeServicesInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeServicesOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if len(input.Services) > 10 {
		return nil, fmt.Errorf("InvalidParameterException: service names can have at most 10 items (got %d)", len(input.Services))
	}
	f.describeServiceBatches = append(f.describeServiceBatches, len(input.Services))
	byID := map[string]ecstypes.Service{}
	for _, service := range f.services {
		if arn := aws.ToString(service.ServiceArn); arn != "" {
			byID[arn] = service
		}
		if name := aws.ToString(service.ServiceName); name != "" {
			byID[name] = service
		}
	}
	out := make([]ecstypes.Service, 0, len(input.Services))
	for _, id := range input.Services {
		if svc, ok := byID[id]; ok {
			out = append(out, svc)
		}
	}
	return &awsecs.DescribeServicesOutput{Services: out}, nil
}

func (f *fakeRuntimeECSAPI) ListTasks(ctx context.Context, input *awsecs.ListTasksInput, optFns ...func(*awsecs.Options)) (*awsecs.ListTasksOutput, error) {
	f.listTaskCalls++
	if f.err != nil {
		return nil, f.err
	}
	arns := make([]string, len(f.tasks))
	for i, task := range f.tasks {
		arns[i] = aws.ToString(task.TaskArn)
	}
	return &awsecs.ListTasksOutput{TaskArns: arns}, nil
}

func (f *fakeRuntimeECSAPI) DescribeTasks(ctx context.Context, input *awsecs.DescribeTasksInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeTasksOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if len(input.Tasks) > 100 {
		return nil, fmt.Errorf("InvalidParameterException: tasks can have at most 100 items (got %d)", len(input.Tasks))
	}
	f.describeTaskBatches = append(f.describeTaskBatches, len(input.Tasks))
	byARN := map[string]ecstypes.Task{}
	for _, task := range f.tasks {
		byARN[aws.ToString(task.TaskArn)] = task
	}
	out := make([]ecstypes.Task, 0, len(input.Tasks))
	for _, arn := range input.Tasks {
		if task, ok := byARN[arn]; ok {
			out = append(out, task)
		}
	}
	return &awsecs.DescribeTasksOutput{Tasks: out}, nil
}

type fakeELBAPI struct {
	targetGroups      []elbtypes.TargetGroup
	loadBalancers     []elbtypes.LoadBalancer
	targetGroupPages  [][]elbtypes.TargetGroup
	loadBalancerPages [][]elbtypes.LoadBalancer
	failIfCalled      bool
}

func (f *fakeELBAPI) DescribeTargetGroups(ctx context.Context, input *elbv2.DescribeTargetGroupsInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeTargetGroupsOutput, error) {
	if f.failIfCalled {
		return nil, fmt.Errorf("DescribeTargetGroups should not have been called")
	}
	if len(f.targetGroupPages) > 0 {
		idx := 0
		if input.Marker != nil {
			_, _ = fmt.Sscanf(*input.Marker, "page-%d", &idx)
		}
		if idx >= len(f.targetGroupPages) {
			return &elbv2.DescribeTargetGroupsOutput{}, nil
		}
		var next *string
		if idx+1 < len(f.targetGroupPages) {
			next = stringPtr(fmt.Sprintf("page-%d", idx+1))
		}
		return &elbv2.DescribeTargetGroupsOutput{
			TargetGroups: append([]elbtypes.TargetGroup(nil), f.targetGroupPages[idx]...),
			NextMarker:   next,
		}, nil
	}
	return &elbv2.DescribeTargetGroupsOutput{TargetGroups: append([]elbtypes.TargetGroup(nil), f.targetGroups...)}, nil
}

func (f *fakeELBAPI) DescribeLoadBalancers(ctx context.Context, input *elbv2.DescribeLoadBalancersInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	if f.failIfCalled {
		return nil, fmt.Errorf("DescribeLoadBalancers should not have been called")
	}
	if len(f.loadBalancerPages) > 0 {
		idx := 0
		if input.Marker != nil {
			_, _ = fmt.Sscanf(*input.Marker, "page-%d", &idx)
		}
		if idx >= len(f.loadBalancerPages) {
			return &elbv2.DescribeLoadBalancersOutput{}, nil
		}
		var next *string
		if idx+1 < len(f.loadBalancerPages) {
			next = stringPtr(fmt.Sprintf("page-%d", idx+1))
		}
		return &elbv2.DescribeLoadBalancersOutput{
			LoadBalancers: append([]elbtypes.LoadBalancer(nil), f.loadBalancerPages[idx]...),
			NextMarker:    next,
		}, nil
	}
	return &elbv2.DescribeLoadBalancersOutput{LoadBalancers: append([]elbtypes.LoadBalancer(nil), f.loadBalancers...)}, nil
}

type fakeEC2API struct {
	networkInterfaces  []ec2types.NetworkInterface
	securityGroups     []ec2types.SecurityGroup
	describeENIBatches []int
	describeSGBatches  []int
}

func (f *fakeEC2API) DescribeNetworkInterfaces(ctx context.Context, input *awsec2.DescribeNetworkInterfacesInput, optFns ...func(*awsec2.Options)) (*awsec2.DescribeNetworkInterfacesOutput, error) {
	if len(input.NetworkInterfaceIds) > 200 {
		return nil, fmt.Errorf("InvalidParameterValue: network interface ids can have at most 200 items (got %d)", len(input.NetworkInterfaceIds))
	}
	f.describeENIBatches = append(f.describeENIBatches, len(input.NetworkInterfaceIds))
	byID := map[string]ec2types.NetworkInterface{}
	for _, eni := range f.networkInterfaces {
		byID[aws.ToString(eni.NetworkInterfaceId)] = eni
	}
	out := make([]ec2types.NetworkInterface, 0, len(input.NetworkInterfaceIds))
	for _, id := range input.NetworkInterfaceIds {
		if eni, ok := byID[id]; ok {
			out = append(out, eni)
		}
	}
	return &awsec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: out}, nil
}

func (f *fakeEC2API) DescribeSecurityGroups(ctx context.Context, input *awsec2.DescribeSecurityGroupsInput, optFns ...func(*awsec2.Options)) (*awsec2.DescribeSecurityGroupsOutput, error) {
	if len(input.GroupIds) > 200 {
		return nil, fmt.Errorf("InvalidParameterValue: group ids can have at most 200 items (got %d)", len(input.GroupIds))
	}
	f.describeSGBatches = append(f.describeSGBatches, len(input.GroupIds))
	byID := map[string]ec2types.SecurityGroup{}
	for _, sg := range f.securityGroups {
		byID[aws.ToString(sg.GroupId)] = sg
	}
	out := make([]ec2types.SecurityGroup, 0, len(input.GroupIds))
	for _, id := range input.GroupIds {
		if sg, ok := byID[id]; ok {
			out = append(out, sg)
		}
	}
	return &awsec2.DescribeSecurityGroupsOutput{SecurityGroups: out}, nil
}
