package lambda

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	awslambda "github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/distribution/reference"
	"github.com/stackArmor/trivy-plugin-vdr/internal/awsconfig"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

const (
	Provider        = "aws-lambda"
	latest          = "$LATEST"
	latestPublished = "$LATEST.PUBLISHED"
)

type Options struct {
	Regions      []string
	Profile      string
	RoleARN      string
	SkipExposure bool
}

type Collection struct {
	Inventory        *model.Inventory
	Ignored          int // non-image function versions
	Incomplete       bool
	ObservedExposure map[string]model.Exposure
	ExposureNotes    []string // optional endpoint metadata that could not be read
	TagNotes         []string // optional function tags that could not be read
}

// Collect inventories the images Lambda resolved at deployment time, including
// published versions that can still receive invocations by version or alias.
func Collect(ctx context.Context, opts Options) (Collection, error) {
	regions := opts.Regions
	var initialRegion string
	if len(regions) > 0 {
		initialRegion = regions[0]
	}
	cfg, err := awsconfig.Load(ctx, initialRegion, opts.Profile, opts.RoleARN)
	if err != nil {
		return Collection{}, err
	}
	if len(regions) == 0 {
		regions, err = enabledRegions(ctx, cfg)
		if err != nil {
			return Collection{}, err
		}
	}
	scope := model.NewCloudContext(model.CloudProviderAWS, "", regions)
	b := builder{
		Collection: Collection{Inventory: &model.Inventory{ContextName: "lambda", Cloud: scope}},
		images:     map[imageKey]*model.ImageInventory{},
		seen:       map[string]struct{}{},
	}
	for _, region := range scope.Regions {
		regional := cfg
		regional.Region = region
		b.collectRegion(ctx, region, awslambda.NewFromConfig(regional))
		if err := ctx.Err(); err != nil {
			return Collection{}, err
		}
	}
	for _, image := range b.images {
		sort.Slice(image.Resources, func(i, j int) bool {
			return image.Resources[i].CanonicalID < image.Resources[j].CanonicalID
		})
		b.Inventory.Images = append(b.Inventory.Images, *image)
	}
	sort.Slice(b.Inventory.Images, func(i, j int) bool {
		if b.Inventory.Images[i].ImageRef != b.Inventory.Images[j].ImageRef {
			return b.Inventory.Images[i].ImageRef < b.Inventory.Images[j].ImageRef
		}
		return b.Inventory.Images[i].Platform < b.Inventory.Images[j].Platform
	})
	sort.Slice(b.Inventory.Resources, func(i, j int) bool {
		return b.Inventory.Resources[i].Resource.CanonicalID < b.Inventory.Resources[j].Resource.CanonicalID
	})
	if !opts.SkipExposure && len(b.Inventory.Resources) > 0 {
		observed, notes := collectGatewayExposure(ctx, cfg, b.Inventory)
		if err := ctx.Err(); err != nil {
			return Collection{}, err
		}
		b.ObservedExposure = observed
		b.ExposureNotes = notes
	}
	return b.Collection, nil
}

func enabledRegions(ctx context.Context, cfg aws.Config) ([]string, error) {
	if cfg.Region == "" {
		return nil, fmt.Errorf("set an AWS region in your profile or AWS_REGION to discover enabled regions, or pass --region to select regions")
	}
	result, err := ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, fmt.Errorf("discover enabled AWS regions: %w; pass --region to select regions explicitly", err)
	}
	var regions []string
	for _, region := range result.Regions {
		if name := aws.ToString(region.RegionName); name != "" {
			regions = append(regions, name)
		}
	}
	if len(regions) == 0 {
		return nil, fmt.Errorf("AWS returned no enabled regions")
	}
	return regions, nil
}

type inventoryAPI interface {
	awslambda.ListFunctionsAPIClient
	GetFunction(context.Context, *awslambda.GetFunctionInput, ...func(*awslambda.Options)) (*awslambda.GetFunctionOutput, error)
	ListTags(context.Context, *awslambda.ListTagsInput, ...func(*awslambda.Options)) (*awslambda.ListTagsOutput, error)
}

type imageKey struct {
	imageRef string
	platform string
}

type builder struct {
	Collection
	images map[imageKey]*model.ImageInventory
	seen   map[string]struct{}
}

func (b *builder) collectRegion(ctx context.Context, region string, client inventoryAPI) {
	pages := awslambda.NewListFunctionsPaginator(client, &awslambda.ListFunctionsInput{
		FunctionVersion: types.FunctionVersionAll,
	})
	tags := map[string]map[string]string{}
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			b.incomplete("list Lambda functions in %s: %v", region, err)
			return
		}
		for _, function := range page.Functions {
			if ctx.Err() != nil {
				return
			}
			// Read the account from the listing even if every function is ZIP packaged.
			id, err := arn.Parse(aws.ToString(function.FunctionArn))
			if err == nil && id.Service == "lambda" && id.Region == region && b.Inventory.Cloud.AccountID == "" {
				b.Inventory.Cloud.AccountID = id.AccountID
			}
			if function.PackageType != types.PackageTypeImage {
				b.Ignored++
				continue
			}
			kind, tail, _ := strings.Cut(id.Resource, ":")
			name, qualifier, _ := strings.Cut(tail, ":")
			if err != nil || id.Service != "lambda" || id.Region != region || id.AccountID != b.Inventory.Cloud.AccountID || id.AccountID == "" || kind != "function" || name == "" {
				b.incomplete("Lambda image function in %s has an invalid or out-of-scope ARN: %q", region, aws.ToString(function.FunctionArn))
				continue
			}
			version := aws.ToString(function.Version)
			if version == "" {
				version = qualifier
			}
			if version == "" {
				version = latest
			}
			id.Resource = "function:" + name
			functionARN := id.String()
			versionARN := functionARN
			input := &awslambda.GetFunctionInput{FunctionName: aws.String(functionARN)}
			if version != latest {
				versionARN += ":" + version
				input.Qualifier = aws.String(version)
			}
			if _, ok := b.seen[versionARN]; ok {
				continue
			}
			b.seen[versionARN] = struct{}{}
			result, err := client.GetFunction(ctx, input)
			if err != nil {
				b.incomplete("get Lambda image for %s: %v", versionARN, err)
				continue
			}
			image, repository := deployedImage(result.Code)
			if image == "" {
				b.incomplete("Lambda function %s did not return a digest-pinned image URI", versionARN)
				continue
			}
			if _, ok := tags[functionARN]; !ok {
				result, err := client.ListTags(ctx, &awslambda.ListTagsInput{Resource: aws.String(functionARN)})
				if err != nil {
					b.TagNotes = append(b.TagNotes, fmt.Sprintf("list Lambda tags for %s: %v", functionARN, err))
					tags[functionARN] = nil
				} else {
					tags[functionARN] = result.Tags
				}
			}
			var resultArchs []types.Architecture
			if result.Configuration != nil {
				resultArchs = result.Configuration.Architectures
			}
			arch, platform := functionArchitecture(resultArchs, function.Architectures)
			b.addImage(functionARN, versionARN, region, name, version, image, repository, arch, platform, tags[functionARN], function.CapacityProviderConfig != nil)
		}
	}
}

// A configured tag may already be pinned. Never resolve a mutable tag as a
// fallback since it can point at a different image than the deployed version.
func deployedImage(code *types.FunctionCodeLocation) (image, repository string) {
	if code == nil {
		return "", ""
	}
	for _, uri := range []*string{code.ResolvedImageUri, code.ImageUri} {
		named, err := reference.ParseNormalizedNamed(aws.ToString(uri))
		if err != nil {
			continue
		}
		if digested, ok := named.(reference.Digested); ok {
			repository := reference.TrimNamed(named).Name()
			return repository + "@" + digested.Digest().String(), repository
		}
	}
	return "", ""
}

func (b *builder) incomplete(message string, args ...any) {
	b.Incomplete = true
	b.Inventory.Warnings = append(b.Inventory.Warnings, fmt.Sprintf(message, args...))
}

func functionArchitecture(configs ...[]types.Architecture) (arch, platform string) {
	for _, list := range configs {
		for _, value := range list {
			trimmed := strings.TrimSpace(string(value))
			if trimmed == "" {
				continue
			}
			switch types.Architecture(trimmed) {
			case types.ArchitectureArm64:
				return string(types.ArchitectureArm64), "linux/arm64"
			case types.ArchitectureX8664:
				return string(types.ArchitectureX8664), "linux/amd64"
			default:
				return trimmed, ""
			}
		}
	}
	return string(types.ArchitectureX8664), "linux/amd64"
}

func (b *builder) addImage(functionARN, versionARN, region, name, version, image, repository, arch, platform string, tags map[string]string, managedInstances bool) {
	ref := model.ResourceRef{
		APIVersion: "lambda.amazonaws.com/v1", Kind: "Function", Provider: Provider,
		Region: region, Name: name, UID: functionARN, CanonicalID: versionARN, DisplayID: versionARN,
	}
	const containerType = "container"
	metadata := map[string]string{
		"lambda.functionArn":  functionARN,
		"lambda.version":      version,
		"lambda.packageType":  string(types.PackageTypeImage),
		"lambda.architecture": arch,
	}
	if managedInstances || version == latestPublished {
		metadata["lambda.managedInstances"] = "true"
	}
	b.Inventory.Resources = append(b.Inventory.Resources, model.ResourceInventory{
		Resource:         ref,
		Labels:           maps.Clone(tags),
		ProviderMetadata: metadata,
		Images:           []model.ContainerImage{{Name: version, ContainerType: containerType, ImageRef: image, NormalizedImage: repository}},
	})
	key := imageKey{imageRef: image, platform: platform}
	entry := b.images[key]
	if entry == nil {
		entry = &model.ImageInventory{ImageRef: image, NormalizedImage: repository, Platform: platform}
		b.images[key] = entry
	}
	ref.ContainerName = version
	ref.ContainerType = containerType
	entry.Resources = append(entry.Resources, ref)
}
