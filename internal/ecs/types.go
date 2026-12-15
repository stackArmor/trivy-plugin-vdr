package ecs

import (
	"context"
	"fmt"
	"strings"
)

const Provider = "aws-ecs"

type TaskDefinitionScope string

const (
	TaskDefinitionScopeInUse  TaskDefinitionScope = "in-use"
	TaskDefinitionScopeLatest TaskDefinitionScope = "latest"
	TaskDefinitionScopeAll    TaskDefinitionScope = "all"
)

func ParseTaskDefinitionScope(value string) (TaskDefinitionScope, error) {
	normalized := TaskDefinitionScope(strings.ToLower(strings.TrimSpace(value)))
	switch normalized {
	case "", TaskDefinitionScopeInUse:
		return TaskDefinitionScopeInUse, nil
	case TaskDefinitionScopeLatest, TaskDefinitionScopeAll:
		return normalized, nil
	default:
		return "", fmt.Errorf("invalid task-definition-scope %q: must be in-use, latest, or all", value)
	}
}

type Options struct {
	Regions             []string
	TaskDefinitionScope TaskDefinitionScope
}

type TaskDefinition struct {
	Region                  string
	Arn                     string
	Family                  string
	Revision                int32
	Status                  string
	Tags                    map[string]string
	NetworkMode             string
	ExecutionRoleArn        string
	TaskRoleArn             string
	RequiresCompatibilities []string
	Containers              []ContainerDefinition
}

type ContainerDefinition struct {
	Name                           string
	Image                          string
	Essential                      bool
	Privileged                     bool
	ReadonlyRootFilesystem         bool
	User                           string
	CapabilitiesAdd                []string
	CapabilitiesDrop               []string
	DockerSecurityOptions          []string
	InitProcessEnabled             *bool
	LogDriver                      string
	RepositoryCredentialsSecretARN string
	PortMappings                   []PortMapping
	Secrets                        []SecretRef
	EnvironmentFiles               []EnvironmentFileRef
}

type PortMapping struct {
	ContainerPort int32
	HostPort      int32
	Protocol      string
}

type SecretRef struct {
	Name      string
	ValueFrom string
}

type EnvironmentFileRef struct {
	Type  string
	Value string
}

type InventoryClient interface {
	ListTaskDefinitions(ctx context.Context, region string) ([]TaskDefinition, error)
}

type ScopedInventoryClient interface {
	ListTaskDefinitionsWithScope(ctx context.Context, region string, scope TaskDefinitionScope) ([]TaskDefinition, []string, error)
}

type Collector struct {
	Client InventoryClient
}
