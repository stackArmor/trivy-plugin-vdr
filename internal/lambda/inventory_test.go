package lambda

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awslambda "github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

type fakeInventoryAPI struct {
	functions []types.FunctionConfiguration
	getByKey  map[string]*awslambda.GetFunctionOutput
	tagsByARN map[string]map[string]string
}

func (f fakeInventoryAPI) ListFunctions(_ context.Context, _ *awslambda.ListFunctionsInput, _ ...func(*awslambda.Options)) (*awslambda.ListFunctionsOutput, error) {
	return &awslambda.ListFunctionsOutput{Functions: f.functions}, nil
}

func (f fakeInventoryAPI) GetFunction(_ context.Context, in *awslambda.GetFunctionInput, _ ...func(*awslambda.Options)) (*awslambda.GetFunctionOutput, error) {
	key := aws.ToString(in.FunctionName)
	if q := aws.ToString(in.Qualifier); q != "" {
		key += ":" + q
	}
	return f.getByKey[key], nil
}

func (f fakeInventoryAPI) ListTags(_ context.Context, in *awslambda.ListTagsInput, _ ...func(*awslambda.Options)) (*awslambda.ListTagsOutput, error) {
	return &awslambda.ListTagsOutput{Tags: f.tagsByARN[aws.ToString(in.Resource)]}, nil
}

func TestCollectRegionArchitectureExtractionAndMultiArchSeparation(t *testing.T) {
	const (
		region = "us-east-1"
		shared = "123456789012.dkr.ecr.us-east-1.amazonaws.com/shared@sha256:"
	)
	digest := strings.Repeat("a", 64)
	imageURI := shared + digest

	armFromGetARN := "arn:aws:lambda:us-east-1:123456789012:function:arm-from-get"
	armFromListARN := "arn:aws:lambda:us-east-1:123456789012:function:arm-from-list"
	defaultX86ARN := "arn:aws:lambda:us-east-1:123456789012:function:default-x86"

	client := fakeInventoryAPI{
		functions: []types.FunctionConfiguration{
			{
				FunctionArn:   aws.String(armFromGetARN),
				PackageType:   types.PackageTypeImage,
				Version:       aws.String("$LATEST"),
				Architectures: []types.Architecture{types.ArchitectureX8664}, // overridden by GetFunction Configuration
			},
			{
				FunctionArn:   aws.String(armFromListARN),
				PackageType:   types.PackageTypeImage,
				Version:       aws.String("$LATEST"),
				Architectures: []types.Architecture{types.ArchitectureArm64}, // used as fallback when GetFunction Configuration is nil
			},
			{
				FunctionArn: aws.String(defaultX86ARN),
				PackageType: types.PackageTypeImage,
				Version:     aws.String("$LATEST"),
				// Architectures omitted -> defaults to x86_64 / linux/amd64
			},
		},
		getByKey: map[string]*awslambda.GetFunctionOutput{
			armFromGetARN: {
				Code:          &types.FunctionCodeLocation{ResolvedImageUri: aws.String(imageURI)},
				Configuration: &types.FunctionConfiguration{Architectures: []types.Architecture{types.ArchitectureArm64}},
			},
			armFromListARN: {
				Code: &types.FunctionCodeLocation{ResolvedImageUri: aws.String(imageURI)},
			},
			defaultX86ARN: {
				Code: &types.FunctionCodeLocation{ResolvedImageUri: aws.String(imageURI)},
			},
		},
		tagsByARN: map[string]map[string]string{},
	}

	b := builder{
		Collection: Collection{Inventory: &model.Inventory{ContextName: "lambda", Cloud: model.NewCloudContext(model.CloudProviderAWS, "", []string{region})}},
		images:     map[imageKey]*model.ImageInventory{},
		seen:       map[string]struct{}{},
	}
	b.collectRegion(context.Background(), region, client)
	for _, img := range b.images {
		sort.Slice(img.Resources, func(i, j int) bool {
			return img.Resources[i].CanonicalID < img.Resources[j].CanonicalID
		})
		b.Inventory.Images = append(b.Inventory.Images, *img)
	}
	sort.Slice(b.Inventory.Images, func(i, j int) bool {
		if b.Inventory.Images[i].ImageRef != b.Inventory.Images[j].ImageRef {
			return b.Inventory.Images[i].ImageRef < b.Inventory.Images[j].ImageRef
		}
		return b.Inventory.Images[i].Platform < b.Inventory.Images[j].Platform
	})

	if len(b.Inventory.Resources) != 3 {
		t.Fatalf("resources = %d, want 3", len(b.Inventory.Resources))
	}
	wantArch := map[string]string{
		armFromGetARN:  "arm64",
		armFromListARN: "arm64",
		defaultX86ARN:  "x86_64",
	}
	for _, res := range b.Inventory.Resources {
		if got := res.ProviderMetadata["lambda.architecture"]; got != wantArch[res.Resource.CanonicalID] {
			t.Errorf("%s lambda.architecture = %q, want %q", res.Resource.CanonicalID, got, wantArch[res.Resource.CanonicalID])
		}
	}

	// Same ImageRef across two architectures produces two ImageInventory entries;
	// the two arm64 functions sharing the same ImageRef are deduplicated together.
	if len(b.Inventory.Images) != 2 {
		t.Fatalf("images = %+v, want 2 (linux/amd64 and linux/arm64)", b.Inventory.Images)
	}
	amd64Img, arm64Img := b.Inventory.Images[0], b.Inventory.Images[1]
	if amd64Img.Platform != "linux/amd64" || len(amd64Img.Resources) != 1 || amd64Img.Resources[0].CanonicalID != defaultX86ARN {
		t.Fatalf("amd64 image = %+v", amd64Img)
	}
	if arm64Img.Platform != "linux/arm64" || len(arm64Img.Resources) != 2 ||
		arm64Img.Resources[0].CanonicalID != armFromGetARN || arm64Img.Resources[1].CanonicalID != armFromListARN {
		t.Fatalf("arm64 image = %+v", arm64Img)
	}
}
