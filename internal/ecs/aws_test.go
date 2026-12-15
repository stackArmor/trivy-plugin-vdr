package ecs

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	awsecs "github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func TestAWSClientInventoryListsAndDescribesActiveTaskDefinitions(t *testing.T) {
	api := &fakeECSAPI{
		listPages: []*awsecs.ListTaskDefinitionsOutput{
			{
				TaskDefinitionArns: []string{"arn:aws:ecs:us-east-1:123:task-definition/api:7"},
				NextToken:          stringPtr("next"),
			},
			{
				TaskDefinitionArns: []string{"arn:aws:ecs:us-east-1:123:task-definition/worker:2"},
			},
		},
		describe: map[string]*awsecs.DescribeTaskDefinitionOutput{
			"arn:aws:ecs:us-east-1:123:task-definition/api:7": {
				TaskDefinition: &types.TaskDefinition{
					TaskDefinitionArn: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/api:7"),
					Family:            stringPtr("api"),
					Revision:          7,
					Status:            types.TaskDefinitionStatusActive,
					NetworkMode:       types.NetworkModeAwsvpc,
					ExecutionRoleArn:  stringPtr("arn:aws:iam::123:role/exec"),
					TaskRoleArn:       stringPtr("arn:aws:iam::123:role/task"),
					RequiresCompatibilities: []types.Compatibility{
						types.CompatibilityFargate,
					},
					ContainerDefinitions: []types.ContainerDefinition{{
						Name:      stringPtr("api"),
						Image:     stringPtr("123.dkr.ecr.us-east-1.amazonaws.com/api:1"),
						Essential: boolPtr(true),
						RepositoryCredentials: &types.RepositoryCredentials{
							CredentialsParameter: stringPtr("arn:aws:secretsmanager:us-east-1:123:secret:dockerhub"),
						},
						PortMappings: []types.PortMapping{{
							ContainerPort: int32Ptr(443),
							HostPort:      int32Ptr(443),
							Protocol:      types.TransportProtocolTcp,
						}},
					}},
				},
				Tags: []types.Tag{{
					Key:   stringPtr("vdr.fedramp.io/security-impact-profile"),
					Value: stringPtr("cr-h_ir-h_ar-h"),
				}},
			},
			"arn:aws:ecs:us-east-1:123:task-definition/worker:2": {
				TaskDefinition: &types.TaskDefinition{
					TaskDefinitionArn: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/worker:2"),
					Family:            stringPtr("worker"),
					Revision:          2,
					Status:            types.TaskDefinitionStatusActive,
					ContainerDefinitions: []types.ContainerDefinition{{
						Name:  stringPtr("worker"),
						Image: stringPtr("example.com/worker:2"),
					}},
				},
			},
		},
	}
	client := awsInventoryClient{region: "us-east-1", ecs: api}

	got, err := client.ListTaskDefinitions(context.Background(), "us-east-1")
	if err != nil {
		t.Fatalf("ListTaskDefinitions returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("task definitions = %d, want 2: %#v", len(got), got)
	}
	for _, input := range api.describeInputs {
		if !reflect.DeepEqual(input.Include, []types.TaskDefinitionField{types.TaskDefinitionFieldTags}) {
			t.Fatalf("DescribeTaskDefinition Include = %#v, want TAGS", input.Include)
		}
	}
	wantFirst := TaskDefinition{
		Region:                  "us-east-1",
		Arn:                     "arn:aws:ecs:us-east-1:123:task-definition/api:7",
		Family:                  "api",
		Revision:                7,
		Status:                  "ACTIVE",
		Tags:                    map[string]string{"vdr.fedramp.io/security-impact-profile": "cr-h_ir-h_ar-h"},
		NetworkMode:             "awsvpc",
		ExecutionRoleArn:        "arn:aws:iam::123:role/exec",
		TaskRoleArn:             "arn:aws:iam::123:role/task",
		RequiresCompatibilities: []string{"FARGATE"},
		Containers: []ContainerDefinition{{
			Name:                           "api",
			Image:                          "123.dkr.ecr.us-east-1.amazonaws.com/api:1",
			Essential:                      true,
			RepositoryCredentialsSecretARN: "arn:aws:secretsmanager:us-east-1:123:secret:dockerhub",
			PortMappings: []PortMapping{{
				ContainerPort: 443,
				HostPort:      443,
				Protocol:      "tcp",
			}},
		}},
	}
	if !reflect.DeepEqual(got[0], wantFirst) {
		t.Fatalf("first task definition = %#v, want %#v", got[0], wantFirst)
	}
}

func TestLatestTaskDefinitionARNsSelectsHighestNumericRevisionPerFamily(t *testing.T) {
	arns := []string{
		"arn:aws:ecs:us-east-1:123:task-definition/api:1",
		"arn:aws:ecs:us-east-1:123:task-definition/api:9",
		"arn:aws:ecs:us-east-1:123:task-definition/api:10",
		"arn:aws:ecs:us-east-1:123:task-definition/api:2",
		"arn:aws:ecs:us-east-1:123:task-definition/worker:3",
		"arn:aws:ecs:us-east-1:123:task-definition/worker:1",
		"arn:aws-us-gov:ecs:us-gov-west-1:123:task-definition/gov_app:2",
		"arn:aws-us-gov:ecs:us-gov-west-1:123:task-definition/gov_app:12",
		"custom-unparseable-arn",
	}

	got := latestTaskDefinitionARNs(arns)
	want := []string{
		"arn:aws-us-gov:ecs:us-gov-west-1:123:task-definition/gov_app:12",
		"arn:aws:ecs:us-east-1:123:task-definition/api:10",
		"arn:aws:ecs:us-east-1:123:task-definition/worker:3",
		"custom-unparseable-arn",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("latestTaskDefinitionARNs = %v, want %v", got, want)
	}
}

func TestAWSClientListTaskDefinitionsWithScopeInUseAndSnapshotCaching(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	services := make([]types.Service, 12)
	describe := map[string]*awsecs.DescribeTaskDefinitionOutput{}
	for i := range services {
		family := fmt.Sprintf("svc-%02d", i)
		arn := fmt.Sprintf("arn:aws:ecs:us-east-1:123:task-definition/%s:5", family)
		services[i] = types.Service{
			ClusterArn:     stringPtr(cluster),
			ServiceArn:     stringPtr(fmt.Sprintf("arn:aws:ecs:us-east-1:123:service/prod/%s", family)),
			ServiceName:    stringPtr(family),
			Status:         stringPtr("ACTIVE"),
			TaskDefinition: stringPtr(arn),
			DesiredCount:   1,
			RunningCount:   1,
		}
		describe[arn] = fakeDescribeOutput(arn, family, 5)
	}
	// Add a rolling deployment on svc-00 referencing revision 4, plus an INACTIVE deployment on rev 3.
	rev4ARN := "arn:aws:ecs:us-east-1:123:task-definition/svc-00:4"
	services[0].Deployments = []types.Deployment{
		{Status: stringPtr("PRIMARY"), TaskDefinition: services[0].TaskDefinition, DesiredCount: 1, RunningCount: 1},
		{Status: stringPtr("ACTIVE"), TaskDefinition: stringPtr(rev4ARN), DesiredCount: 1, RunningCount: 1},
		{Status: stringPtr("INACTIVE"), TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/svc-00:3")},
	}
	describe[rev4ARN] = fakeDescribeOutput(rev4ARN, "svc-00", 4)

	// Add an INACTIVE service that must be excluded.
	services = append(services, types.Service{
		ClusterArn:     stringPtr(cluster),
		ServiceArn:     stringPtr("arn:aws:ecs:us-east-1:123:service/prod/retired"),
		ServiceName:    stringPtr("retired"),
		Status:         stringPtr("INACTIVE"),
		TaskDefinition: stringPtr("arn:aws:ecs:us-east-1:123:task-definition/retired:1"),
	})

	// Add a running standalone task and a duplicate running task referencing svc-00:5.
	batchARN := "arn:aws:ecs:us-east-1:123:task-definition/batch:9"
	describe[batchARN] = fakeDescribeOutput(batchARN, "batch", 9)

	invAPI := &fakeECSAPI{
		listPages: []*awsecs.ListTaskDefinitionsOutput{{
			TaskDefinitionArns: []string{
				"arn:aws:ecs:us-east-1:123:task-definition/svc-00:1",
				"arn:aws:ecs:us-east-1:123:task-definition/svc-00:2",
				"arn:aws:ecs:us-east-1:123:task-definition/retired:1",
			},
		}},
		describe: describe,
	}
	rtAPI := &fakeRuntimeECSAPI{
		clusters: []string{cluster},
		services: services,
		tasks: []types.Task{
			{TaskArn: stringPtr("arn:aws:ecs:us-east-1:123:task/prod/t1"), TaskDefinitionArn: stringPtr(batchARN)},
			{TaskArn: stringPtr("arn:aws:ecs:us-east-1:123:task/prod/t2"), TaskDefinitionArn: services[0].TaskDefinition},
		},
	}

	client := &AWSClient{
		clients:  map[string]awsInventoryClient{"us-east-1": {region: "us-east-1", ecs: invAPI}},
		runtimes: map[string]ecsRuntimeAPI{"us-east-1": rtAPI},
		elbs:     map[string]elbAPI{"us-east-1": &fakeELBAPI{failIfCalled: true}},
		ec2s:     map[string]ec2API{"us-east-1": &fakeEC2API{}},
	}

	got, warnings, err := client.ListTaskDefinitionsWithScope(context.Background(), "us-east-1", TaskDefinitionScopeInUse)
	if err != nil {
		t.Fatalf("ListTaskDefinitionsWithScope returned error: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if invAPI.listCalls != 0 {
		t.Fatalf("ListTaskDefinitions calls = %d, want 0 in in-use mode", invAPI.listCalls)
	}
	// 12 active services + 1 rolling deployment (svc-00:4) + 1 standalone task (batch:9) = 14 unique task defs.
	if len(got) != 14 {
		t.Fatalf("task definitions = %d, want 14", len(got))
	}
	if len(invAPI.describeInputs) != 14 {
		t.Fatalf("DescribeTaskDefinition calls = %d, want 14 (deduplicated)", len(invAPI.describeInputs))
	}

	signals, rtWarnings := client.CollectRuntimeSignals(context.Background(), []string{"us-east-1"})
	if len(rtWarnings) != 0 || len(signals) == 0 {
		t.Fatalf("CollectRuntimeSignals signals=%d warnings=%v", len(signals), rtWarnings)
	}
	_, expWarnings := client.CollectExposureGraph(context.Background(), []string{"us-east-1"}, got)
	if len(expWarnings) != 0 {
		t.Fatalf("CollectExposureGraph warnings = %v", expWarnings)
	}
	if rtAPI.listClusterCalls != 1 || rtAPI.listServiceCalls != 1 || rtAPI.listTaskCalls != 1 {
		t.Fatalf("expected cached runtime snapshot (1 call each), got clusters=%d services=%d tasks=%d",
			rtAPI.listClusterCalls, rtAPI.listServiceCalls, rtAPI.listTaskCalls)
	}
}

func TestAWSClientListTaskDefinitionsWithScopeInUseFailsOnRuntimeError(t *testing.T) {
	invAPI := &fakeECSAPI{describe: map[string]*awsecs.DescribeTaskDefinitionOutput{}}
	rtAPI := &fakeRuntimeECSAPI{err: errors.New("AccessDeniedException")}
	client := &AWSClient{
		clients:  map[string]awsInventoryClient{"us-east-1": {region: "us-east-1", ecs: invAPI}},
		runtimes: map[string]ecsRuntimeAPI{"us-east-1": rtAPI},
	}

	_, _, err := client.ListTaskDefinitionsWithScope(context.Background(), "us-east-1", TaskDefinitionScopeInUse)
	if err == nil || !strings.Contains(err.Error(), "AccessDeniedException") {
		t.Fatalf("error = %v, want AccessDeniedException", err)
	}
}

func TestAWSClientListTaskDefinitionsWithScopeLatestUnionsReferencedAndLatestPerFamily(t *testing.T) {
	cluster := "arn:aws:ecs:us-east-1:123:cluster/prod"
	api7 := "arn:aws:ecs:us-east-1:123:task-definition/api:7"
	api10 := "arn:aws:ecs:us-east-1:123:task-definition/api:10"
	nightly3 := "arn:aws:ecs:us-east-1:123:task-definition/nightly:3"

	invAPI := &fakeECSAPI{
		listPages: []*awsecs.ListTaskDefinitionsOutput{{
			TaskDefinitionArns: []string{
				"arn:aws:ecs:us-east-1:123:task-definition/api:1",
				api7,
				"arn:aws:ecs:us-east-1:123:task-definition/api:9",
				api10,
				"arn:aws:ecs:us-east-1:123:task-definition/nightly:1",
				"arn:aws:ecs:us-east-1:123:task-definition/nightly:2",
				nightly3,
			},
		}},
		describe: map[string]*awsecs.DescribeTaskDefinitionOutput{
			api7:     fakeDescribeOutput(api7, "api", 7),
			api10:    fakeDescribeOutput(api10, "api", 10),
			nightly3: fakeDescribeOutput(nightly3, "nightly", 3),
		},
	}
	rtAPI := &fakeRuntimeECSAPI{
		clusters: []string{cluster},
		services: []types.Service{{
			ClusterArn:     stringPtr(cluster),
			ServiceName:    stringPtr("api"),
			TaskDefinition: stringPtr(api7), // rolled back to rev 7 while rev 10 is latest
			DesiredCount:   2,
			RunningCount:   2,
		}},
	}
	client := &AWSClient{
		clients:  map[string]awsInventoryClient{"us-east-1": {region: "us-east-1", ecs: invAPI}},
		runtimes: map[string]ecsRuntimeAPI{"us-east-1": rtAPI},
	}

	got, warnings, err := client.ListTaskDefinitionsWithScope(context.Background(), "us-east-1", TaskDefinitionScopeLatest)
	if err != nil {
		t.Fatalf("ListTaskDefinitionsWithScope(latest) returned error: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	wantARNs := []string{api10, api7, nightly3}
	var gotARNs []string
	for _, td := range got {
		gotARNs = append(gotARNs, td.Arn)
	}
	if !reflect.DeepEqual(gotARNs, wantARNs) {
		t.Fatalf("ARNs = %v, want %v", gotARNs, wantARNs)
	}
}

func TestAWSClientListTaskDefinitionsWithScopeLatestFallsBackOnRuntimeError(t *testing.T) {
	api10 := "arn:aws:ecs:us-east-1:123:task-definition/api:10"
	invAPI := &fakeECSAPI{
		listPages: []*awsecs.ListTaskDefinitionsOutput{{
			TaskDefinitionArns: []string{
				"arn:aws:ecs:us-east-1:123:task-definition/api:1",
				api10,
			},
		}},
		describe: map[string]*awsecs.DescribeTaskDefinitionOutput{
			api10: fakeDescribeOutput(api10, "api", 10),
		},
	}
	rtAPI := &fakeRuntimeECSAPI{err: errors.New("AccessDeniedException")}
	client := &AWSClient{
		clients:  map[string]awsInventoryClient{"us-east-1": {region: "us-east-1", ecs: invAPI}},
		runtimes: map[string]ecsRuntimeAPI{"us-east-1": rtAPI},
	}

	got, warnings, err := client.ListTaskDefinitionsWithScope(context.Background(), "us-east-1", TaskDefinitionScopeLatest)
	if err != nil {
		t.Fatalf("ListTaskDefinitionsWithScope(latest) returned error: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "latest ACTIVE task definition revision per family only") {
		t.Fatalf("warnings = %v, want fallback warning", warnings)
	}
	if len(got) != 1 || got[0].Arn != api10 {
		t.Fatalf("got = %#v, want [%s]", got, api10)
	}
}

func TestAWSClientListTaskDefinitionsWithScopeAllReturnsAllActiveRevisions(t *testing.T) {
	api1 := "arn:aws:ecs:us-east-1:123:task-definition/api:1"
	api2 := "arn:aws:ecs:us-east-1:123:task-definition/api:2"
	invAPI := &fakeECSAPI{
		listPages: []*awsecs.ListTaskDefinitionsOutput{{
			TaskDefinitionArns: []string{api1, api2},
		}},
		describe: map[string]*awsecs.DescribeTaskDefinitionOutput{
			api1: fakeDescribeOutput(api1, "api", 1),
			api2: fakeDescribeOutput(api2, "api", 2),
		},
	}
	client := &AWSClient{
		clients: map[string]awsInventoryClient{"us-east-1": {region: "us-east-1", ecs: invAPI}},
	}

	got, warnings, err := client.ListTaskDefinitionsWithScope(context.Background(), "us-east-1", TaskDefinitionScopeAll)
	if err != nil {
		t.Fatalf("ListTaskDefinitionsWithScope(all) returned error: %v", err)
	}
	if len(warnings) != 0 || len(got) != 2 {
		t.Fatalf("got=%d warnings=%v, want 2/0", len(got), warnings)
	}
}

func fakeDescribeOutput(arn, family string, revision int32) *awsecs.DescribeTaskDefinitionOutput {
	return &awsecs.DescribeTaskDefinitionOutput{
		TaskDefinition: &types.TaskDefinition{
			TaskDefinitionArn: stringPtr(arn),
			Family:            stringPtr(family),
			Revision:          revision,
			Status:            types.TaskDefinitionStatusActive,
			ContainerDefinitions: []types.ContainerDefinition{{
				Name:  stringPtr(family),
				Image: stringPtr(fmt.Sprintf("123.dkr.ecr.us-east-1.amazonaws.com/%s:%d", family, revision)),
			}},
		},
	}
}

type fakeECSAPI struct {
	listPages      []*awsecs.ListTaskDefinitionsOutput
	describe       map[string]*awsecs.DescribeTaskDefinitionOutput
	listCalls      int
	describeInputs []*awsecs.DescribeTaskDefinitionInput
}

func (f *fakeECSAPI) ListTaskDefinitions(ctx context.Context, input *awsecs.ListTaskDefinitionsInput, optFns ...func(*awsecs.Options)) (*awsecs.ListTaskDefinitionsOutput, error) {
	if input.Status != types.TaskDefinitionStatusActive {
		return nil, errors.New("status was not ACTIVE")
	}
	if f.listCalls >= len(f.listPages) {
		return &awsecs.ListTaskDefinitionsOutput{}, nil
	}
	page := f.listPages[f.listCalls]
	f.listCalls++
	return page, nil
}

func (f *fakeECSAPI) DescribeTaskDefinition(ctx context.Context, input *awsecs.DescribeTaskDefinitionInput, optFns ...func(*awsecs.Options)) (*awsecs.DescribeTaskDefinitionOutput, error) {
	f.describeInputs = append(f.describeInputs, input)
	return f.describe[*input.TaskDefinition], nil
}

func stringPtr(value string) *string {
	return &value
}

func boolPtr(value bool) *bool {
	return &value
}

func int32Ptr(value int32) *int32 {
	return &value
}
