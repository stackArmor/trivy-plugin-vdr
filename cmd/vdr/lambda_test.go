package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-vdr/internal/config"
	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
)

func TestLambdaEndpointPermissionDoesNotFailImageScan(t *testing.T) {
	const functionARN = "arn:aws:lambda:us-east-1:123456789012:function:payments"
	image := "123456789012.dkr.ecr.us-east-1.amazonaws.com/payments@sha256:" + strings.Repeat("a", 64)
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/2015-03-31/functions":
			fmt.Fprintf(w, `{"Functions":[{"FunctionArn":%q,"PackageType":"Image","Version":"$LATEST"}]}`, functionARN)
		case strings.HasPrefix(r.URL.Path, "/2015-03-31/functions/"):
			fmt.Fprintf(w, `{"Code":{"ResolvedImageUri":%q}}`, image)
		default:
			w.Header().Set("x-amzn-errortype", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"message":"permission denied"}`)
		}
	}))
	defer aws.Close()
	t.Setenv("AWS_ENDPOINT_URL", aws.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	bin := t.TempDir()
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(bin, "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(bin, "config"))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	fakeTrivy := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo '{"Version":"0.test"}'
  exit 0
fi
for arg in "$@"; do
  case "$arg" in --download-db-only|--download-java-db-only) exit 0 ;; esac
done
if [ "$VDR_TEST_LAMBDA_PULL_FAILURE" = "true" ]; then
  echo 'UNAUTHORIZED: image pull denied' >&2
  exit 1
fi
echo '{"Results":[]}'
`
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(fakeTrivy), 0755); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("pull_failure=%t", fail), func(t *testing.T) {
			t.Setenv("VDR_TEST_LAMBDA_PULL_FAILURE", fmt.Sprint(fail))
			cfg, err := config.Parse([]string{
				"lambda", "--region", "us-east-1", "--parallel-scans", "1", "--cache-dir", t.TempDir(),
				"--cache-cleanup", "never", "--skip-registry-auth", "--skip-enrichment", "--go-binary-filter=false",
			})
			if err != nil {
				t.Fatal(err)
			}
			var logs, output bytes.Buffer
			err = runLambda(context.Background(), cfg, log.NewWithWriter(&logs, log.LevelInfo), &output)
			if (!fail && err != nil) || (fail && !errors.Is(err, errCompletedWithFailures)) {
				t.Fatalf("runLambda: %v\n%s", err, logs.String())
			}
			if !strings.Contains(logs.String(), "\tINFO\tLambda reachability discovery incomplete:") ||
				!strings.Contains(logs.String(), "\tINFO\tLambda tags unavailable:") {
				t.Fatalf("missing optional discovery notes:\n%s", logs.String())
			}
			var report model.Report
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Assets) != 1 || report.Assets[0].Exposure == nil || report.Assets[0].Exposure.AssessmentStatus != "unassessed" {
				t.Fatalf("assets = %+v", report.Assets)
			}
			for _, warning := range report.Warnings {
				if strings.Contains(warning, "AccessDeniedException") {
					t.Fatalf("optional discovery produced a report warning: %s", warning)
				}
			}
			wanted := 0
			if fail {
				wanted = 1
			}
			if report.Summary.ImageScans == nil || report.Summary.ImageScans.Failed != wanted {
				t.Fatalf("image scans = %+v, wanted %d failure(s)", report.Summary.ImageScans, wanted)
			}
			if fail {
				failedResources := report.Summary.ImageScans.FailedImages[0].AffectedResources
				if len(failedResources) != 1 || failedResources[0] != "lambda:"+functionARN {
					t.Fatalf("failed resources = %v", failedResources)
				}
			}
		})
	}
}
