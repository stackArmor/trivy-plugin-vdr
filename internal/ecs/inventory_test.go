package ecs

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

func TestInventoryCollectsTaskDefinitions(t *testing.T) {
	client := &fakeInventoryClient{
		taskDefinitions: map[string][]TaskDefinition{
			"us-gov-west-1": {{
				Region:   "us-gov-west-1",
				Arn:      "arn:aws-us-gov:ecs:us-gov-west-1:123:task-definition/api:7",
				Family:   "api",
				Revision: 7,
				Status:   "ACTIVE",
				Tags:     map[string]string{"vdr.fedramp.io/security-impact-profile": "cr-h_ir-h_ar-h"},
				Containers: []ContainerDefinition{{
					Name:                           "api",
					Image:                          "123.dkr.ecr.us-gov-west-1.amazonaws.com/api:1",
					RepositoryCredentialsSecretARN: "arn:aws-us-gov:secretsmanager:us-gov-west-1:123:secret:dockerhub",
				}},
			}},
		},
	}

	got, err := (Collector{Client: client}).Collect(context.Background(), Options{Regions: []string{"us-gov-west-1"}})
	if err != nil {
		t.Fatalf("Collect returned error: %v", err)
	}
	if got.ContextName != "ecs" {
		t.Fatalf("ContextName = %q, want ecs", got.ContextName)
	}
	if len(got.Resources) != 1 {
		t.Fatalf("resources = %d, want 1: %#v", len(got.Resources), got.Resources)
	}
	if len(got.Images) != 1 {
		t.Fatalf("images = %d, want 1: %#v", len(got.Images), got.Images)
	}
	if !reflect.DeepEqual(got.Resources[0].Labels, map[string]string{"vdr.fedramp.io/security-impact-profile": "cr-h_ir-h_ar-h"}) {
		t.Fatalf("resource labels = %#v, want task definition tags", got.Resources[0].Labels)
	}

	wantRef := model.ResourceRef{
		APIVersion:    "ecs.amazonaws.com/v1",
		Kind:          "TaskDefinition",
		Provider:      "aws-ecs",
		Region:        "us-gov-west-1",
		Name:          "api:7",
		UID:           "arn:aws-us-gov:ecs:us-gov-west-1:123:task-definition/api:7",
		CanonicalID:   "aws-ecs://us-gov-west-1/task-definition/api:7/container/api",
		DisplayID:     "aws-ecs://us-gov-west-1/task-definition/api:7/container/api",
		ContainerName: "api",
		ContainerType: "container",
	}
	if !reflect.DeepEqual(got.Images[0].Resources, []model.ResourceRef{wantRef}) {
		t.Fatalf("image resources = %#v, want %#v", got.Images[0].Resources, []model.ResourceRef{wantRef})
	}
	if got.Images[0].NormalizedImage != "123.dkr.ecr.us-gov-west-1.amazonaws.com/api" {
		t.Fatalf("NormalizedImage = %q", got.Images[0].NormalizedImage)
	}
	wantCloud := &model.CloudContext{CloudAccount: model.CloudAccount{Provider: "aws", AccountType: "account", AccountID: "123"}, Regions: []string{"us-gov-west-1"}}
	if !reflect.DeepEqual(got.Cloud, wantCloud) {
		t.Fatalf("Cloud = %#v, want %#v", got.Cloud, wantCloud)
	}
}

func TestCloudContextOmitsAccountWhenARNsSpanAccounts(t *testing.T) {
	got, warnings := cloudContext([]string{"us-east-1", " us-west-2 "}, []TaskDefinition{
		{Arn: "arn:aws:ecs:us-east-1:111111111111:task-definition/a:1"},
		{Arn: "arn:aws:ecs:us-west-2:222222222222:task-definition/b:1"},
		{Arn: "not-an-arn"},
	})
	want := &model.CloudContext{CloudAccount: model.CloudAccount{Provider: "aws", AccountType: "account"}, Regions: []string{"us-east-1", "us-west-2"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cloudContext = %#v, want %#v", got, want)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want one multi-account warning", warnings)
	}
}

func TestInventoryDeduplicatesSharedTaskDefinitionImages(t *testing.T) {
	client := &fakeInventoryClient{
		taskDefinitions: map[string][]TaskDefinition{
			"us-east-1": {
				{
					Region:   "us-east-1",
					Arn:      "arn:aws:ecs:us-east-1:123:task-definition/api:7",
					Family:   "api",
					Revision: 7,
					Status:   "ACTIVE",
					Containers: []ContainerDefinition{{
						Name:  "api",
						Image: "example.com/app:1",
					}},
				},
				{
					Region:   "us-east-1",
					Arn:      "arn:aws:ecs:us-east-1:123:task-definition/worker:2",
					Family:   "worker",
					Revision: 2,
					Status:   "ACTIVE",
					Containers: []ContainerDefinition{{
						Name:  "worker",
						Image: "example.com/app:1",
					}},
				},
			},
		},
	}

	got, err := (Collector{Client: client}).Collect(context.Background(), Options{Regions: []string{"us-east-1"}})
	if err != nil {
		t.Fatalf("Collect returned error: %v", err)
	}
	if len(got.Images) != 1 {
		t.Fatalf("images = %d, want one deduplicated image: %#v", len(got.Images), got.Images)
	}
	if len(got.Images[0].Resources) != 2 {
		t.Fatalf("image resources = %#v, want two refs", got.Images[0].Resources)
	}
}

type fakeInventoryClient struct {
	taskDefinitions map[string][]TaskDefinition
}

func (f *fakeInventoryClient) ListTaskDefinitions(ctx context.Context, region string) ([]TaskDefinition, error) {
	return append([]TaskDefinition(nil), f.taskDefinitions[region]...), nil
}

func TestInventoryUsesScopedClientAndWarnsWhenInUseEmpty(t *testing.T) {
	client := &fakeScopedInventoryClient{
		taskDefinitions: map[string][]TaskDefinition{},
	}

	got, _, err := (Collector{Client: client}).CollectResources(context.Background(), Options{Regions: []string{"us-east-1"}})
	if err != nil {
		t.Fatalf("CollectResources returned error: %v", err)
	}
	if client.lastScope != TaskDefinitionScopeInUse {
		t.Fatalf("scope = %q, want %q", client.lastScope, TaskDefinitionScopeInUse)
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "--task-definition-scope latest") {
		t.Fatalf("warnings = %v, want guidance pointing to --task-definition-scope latest/all", got.Warnings)
	}

	_, _, err = (Collector{Client: client}).CollectResources(context.Background(), Options{
		Regions:             []string{"us-east-1"},
		TaskDefinitionScope: TaskDefinitionScopeLatest,
	})
	if err != nil {
		t.Fatalf("CollectResources(latest) returned error: %v", err)
	}
	if client.lastScope != TaskDefinitionScopeLatest {
		t.Fatalf("scope = %q, want %q", client.lastScope, TaskDefinitionScopeLatest)
	}

	_, _, err = (Collector{Client: client}).CollectResources(context.Background(), Options{
		Regions:             []string{"us-east-1"},
		TaskDefinitionScope: "invalid",
	})
	if err == nil || !strings.Contains(err.Error(), "task-definition-scope") {
		t.Fatalf("error = %v, want invalid task-definition-scope error", err)
	}
}

type fakeScopedInventoryClient struct {
	taskDefinitions map[string][]TaskDefinition
	warnings        []string
	lastScope       TaskDefinitionScope
}

func (f *fakeScopedInventoryClient) ListTaskDefinitions(ctx context.Context, region string) ([]TaskDefinition, error) {
	return append([]TaskDefinition(nil), f.taskDefinitions[region]...), nil
}

func (f *fakeScopedInventoryClient) ListTaskDefinitionsWithScope(ctx context.Context, region string, scope TaskDefinitionScope) ([]TaskDefinition, []string, error) {
	f.lastScope = scope
	return append([]TaskDefinition(nil), f.taskDefinitions[region]...), append([]string(nil), f.warnings...), nil
}
