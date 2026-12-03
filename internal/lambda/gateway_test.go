package lambda

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

func TestDeployedGatewayInvocations(t *testing.T) {
	const base = "arn:aws:lambda:us-east-1:123456789012:function:payments"
	for _, uri := range []string{
		base + ":3",
		"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/" + base + ":3/invocations",
	} {
		body := fmt.Appendf(nil, `{"paths":{"/pay":{"post":{"x-amazon-apigateway-integration":{"type":"aws_proxy","uri":%q}}}}}`, uri)
		routes, err := deployedRoutes(body, nil)
		if err != nil || len(routes) != 1 || routes[0].target != base+":3" {
			t.Fatalf("deployedRoutes for %q = %+v, %v", uri, routes, err)
		}
	}
}

func TestGatewayResolvesNamedAndUnqualifiedVersions(t *testing.T) {
	const base = "arn:aws:lambda:us-east-1:123456789012:function:payments"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Name":"live","FunctionVersion":"$LATEST"}`)
	}))
	defer server.Close()
	collector := gatewayCollector{
		cfg: aws.Config{
			Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
			BaseEndpoint: aws.String(server.URL),
		},
		functions: map[string]string{base: base + ":" + latestPublished},
		aliases:   map[string][]string{},
	}
	for target, want := range map[string]string{
		base:                         base + ":" + latestPublished,
		base + ":" + latest:          base,
		base + ":" + latestPublished: base + ":" + latestPublished,
		base + ":live":               base,
	} {
		if got := collector.targetVersions(context.Background(), target); !slices.Equal(got, []string{want}) {
			t.Errorf("targetVersions(%q) = %v, want [%q]", target, got, want)
		}
	}
}
