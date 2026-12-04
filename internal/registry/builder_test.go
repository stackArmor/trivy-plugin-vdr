package registry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
)

type fakeCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls         []fakeCall
	outputs       map[string]string // keyed by command name
	outputsByArgs map[string]string
	errs          map[string]error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, fakeCall{name: name, args: args})
	key := name + " " + strings.Join(args, " ")
	if err, ok := f.errs[name]; ok {
		return nil, nil, err
	}
	if output, ok := f.outputsByArgs[key]; ok {
		return []byte(output), nil, nil
	}
	return []byte(f.outputs[name]), nil, nil
}

func (f *fakeRunner) countCalls(name string) int {
	n := 0
	for _, c := range f.calls {
		if c.name == name {
			n++
		}
	}
	return n
}

func TestBuildGcloudCalledOnceForMultipleGARHosts(t *testing.T) {
	runner := &fakeRunner{outputs: map[string]string{"gcloud": "gar-token"}}
	images := []string{
		"gcr.io/p/a:1",
		"us-central1-docker.pkg.dev/p/r/b:2",
		"gcr.io/p/c:3",
	}
	res, err := Build(context.Background(), images, nil, Options{EnableGcloud: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("gcloud"); got != 1 {
		t.Fatalf("gcloud called %d times, want 1", got)
	}
	auths := readAuths(t, res.Dir)
	for _, host := range []string{"gcr.io", "us-central1-docker.pkg.dev"} {
		a, ok := auths[host]
		if !ok {
			t.Fatalf("missing auth for %s", host)
		}
		if a.Username != "oauth2accesstoken" || a.Password != "gar-token" {
			t.Fatalf("unexpected GAR auth for %s: %+v", host, a)
		}
		credential, ok := res.Credentials[host]
		if !ok || credential.Username != a.Username || credential.Password != a.Password {
			t.Fatalf("result credential for %s does not match Docker config", host)
		}
	}
}

func TestBuildECRCalledOncePerRegion(t *testing.T) {
	runner := &fakeRunner{outputs: map[string]string{"aws": "ecr-token"}}
	images := []string{
		"111111111111.dkr.ecr.us-east-1.amazonaws.com/a:1",
		"111111111111.dkr.ecr.us-east-1.amazonaws.com/b:2", // same host -> no extra call
		"222222222222.dkr.ecr.eu-west-1.amazonaws.com/c:3",
	}
	res, err := Build(context.Background(), images, nil, Options{EnableECR: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("aws"); got != 2 {
		t.Fatalf("aws called %d times, want 2", got)
	}
	// Verify region was threaded into the argv.
	regions := map[string]bool{}
	for _, c := range runner.calls {
		if c.name == "aws" {
			for i, a := range c.args {
				if a == "--region" && i+1 < len(c.args) {
					regions[c.args[i+1]] = true
				}
			}
		}
	}
	if !regions["us-east-1"] || !regions["eu-west-1"] {
		t.Fatalf("expected both regions, got %v", regions)
	}
}

func TestBuildECRAssumesRoleARNBeforeLogin(t *testing.T) {
	runner := &fakeRunner{outputsByArgs: map[string]string{
		"aws sts assume-role --role-arn arn:aws:iam::123456789012:role/VDRReadOnly --role-session-name vdr-ecr-auth": `{
		  "Credentials": {
		    "AccessKeyId": "ASIAVDR",
		    "SecretAccessKey": "secret",
		    "SessionToken": "session"
		  }
		}`,
		"aws ecr get-login-password --region us-east-1": "ecr-token",
	}}

	res, err := Build(context.Background(),
		[]string{"111111111111.dkr.ecr.us-east-1.amazonaws.com/a:1"},
		nil,
		Options{EnableECR: true, AWSRoleARN: "arn:aws:iam::123456789012:role/VDRReadOnly", Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("aws"); got != 2 {
		t.Fatalf("aws called %d times, want sts assume-role and ecr login", got)
	}
	if len(runner.calls) != 2 || strings.Join(runner.calls[0].args, " ") != "sts assume-role --role-arn arn:aws:iam::123456789012:role/VDRReadOnly --role-session-name vdr-ecr-auth" {
		t.Fatalf("first call = %#v, want sts assume-role", runner.calls)
	}
	auths := readAuths(t, res.Dir)
	if auths["111111111111.dkr.ecr.us-east-1.amazonaws.com"].Password != "ecr-token" {
		t.Fatalf("unexpected ECR auth: %+v", auths["111111111111.dkr.ecr.us-east-1.amazonaws.com"])
	}
}

func TestBuildGcloudUsesImpersonatedServiceAccount(t *testing.T) {
	runner := &fakeRunner{outputs: map[string]string{"gcloud": "gar-token"}}

	res, err := Build(context.Background(),
		[]string{"gcr.io/p/a:1"},
		nil,
		Options{EnableGcloud: true, GCPImpersonateServiceAccount: "vdr-reader@example.iam.gserviceaccount.com", Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("gcloud"); got != 1 {
		t.Fatalf("gcloud called %d times, want 1", got)
	}
	args := strings.Join(runner.calls[0].args, " ")
	if !strings.Contains(args, "--impersonate-service-account vdr-reader@example.iam.gserviceaccount.com") {
		t.Fatalf("gcloud args = %q, want impersonation flag", args)
	}
}

func TestBuildMergesAmbientDockerConfigWithGeneratedCredentials(t *testing.T) {
	ambientDir := t.TempDir()
	ambientAuth := newAuth("hub-user", "hub-pass")
	data, err := json.Marshal(map[string]any{
		"auths": map[string]DockerAuth{
			"https://index.docker.io/v1/": ambientAuth,
		},
		"credsStore": "desktop",
	})
	if err != nil {
		t.Fatalf("marshal ambient docker config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ambientDir, "config.json"), data, 0o600); err != nil {
		t.Fatalf("write ambient docker config: %v", err)
	}
	t.Setenv("DOCKER_CONFIG", ambientDir)

	runner := &fakeRunner{outputs: map[string]string{"gcloud": "gar-token"}}
	res, err := Build(context.Background(),
		[]string{"gcr.io/p/a:1", "ripcord/private:1"},
		nil,
		Options{EnableGcloud: true, Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	auths := readAuths(t, res.Dir)
	if auths["gcr.io"].Password != "gar-token" {
		t.Fatalf("missing generated GAR auth: %+v", auths["gcr.io"])
	}
	hub, ok := auths["docker.io"]
	if !ok {
		t.Fatalf("missing ambient Docker Hub auth, got keys %v", keys(auths))
	}
	if hub.Username != "hub-user" || hub.Password != "hub-pass" {
		t.Fatalf("unexpected Docker Hub auth: %+v", hub)
	}
	raw := readRawDockerConfig(t, res.Dir)
	if string(raw["credsStore"]) != `"desktop"` {
		t.Fatalf("credsStore = %s, want desktop", raw["credsStore"])
	}
}

// TestBuildStripsConflictingCredHelperForResolvedHost guards against a real
// incident: Docker (and the go-containerregistry keychain Trivy uses) route a
// registry through an ambient credHelpers[host] entry INSTEAD OF a static
// auths[host] entry when both are present for the same host. An ambient
// `gcloud auth configure-docker` leaves exactly that credHelpers entry for GAR
// hosts, so carrying it through unchanged silently discards the single
// pre-fetched gcloud token this package exists to provide and makes Trivy
// re-invoke `docker-credential-gcloud` per image pull instead -- which is what
// crashed under `--parallel-scans` concurrency (gRPC/gcloud SDK abort,
// thd.h:170 "Check failed: state_ == FAILED", exit 134).
func TestBuildStripsConflictingCredHelperForResolvedHost(t *testing.T) {
	ambientDir := t.TempDir()
	data, err := json.Marshal(map[string]any{
		"auths": map[string]DockerAuth{
			"https://index.docker.io/v1/": newAuth("hub-user", "hub-pass"),
		},
		"credHelpers": map[string]string{
			"gcr.io":     "gcloud",
			"other.host": "some-other-helper",
		},
		"credsStore": "desktop",
	})
	if err != nil {
		t.Fatalf("marshal ambient docker config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ambientDir, "config.json"), data, 0o600); err != nil {
		t.Fatalf("write ambient docker config: %v", err)
	}
	t.Setenv("DOCKER_CONFIG", ambientDir)

	runner := &fakeRunner{outputs: map[string]string{"gcloud": "gar-token"}}
	res, err := Build(context.Background(),
		[]string{"gcr.io/p/a:1"},
		nil,
		Options{EnableGcloud: true, Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	auths := readAuths(t, res.Dir)
	if auths["gcr.io"].Password != "gar-token" {
		t.Fatalf("missing generated GAR auth: %+v", auths["gcr.io"])
	}

	raw := readRawDockerConfig(t, res.Dir)
	var credHelpers map[string]string
	if helpersRaw, ok := raw["credHelpers"]; ok {
		if err := json.Unmarshal(helpersRaw, &credHelpers); err != nil {
			t.Fatalf("unmarshal credHelpers: %v", err)
		}
	}
	if _, stillPresent := credHelpers["gcr.io"]; stillPresent {
		t.Fatalf("credHelpers still shadows resolved host gcr.io: %v", credHelpers)
	}
	// Unrelated hosts keep their ambient credential helper.
	if credHelpers["other.host"] != "some-other-helper" {
		t.Fatalf("credHelpers dropped unrelated host: %v", credHelpers)
	}
	// The global credsStore fallback for hosts VDR doesn't resolve is untouched.
	if string(raw["credsStore"]) != `"desktop"` {
		t.Fatalf("credsStore = %s, want desktop", raw["credsStore"])
	}
}

func TestBuildGcloudFailureWarnsNoToken(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())

	runner := &fakeRunner{errs: map[string]error{"gcloud": errors.New("exec: \"gcloud\": executable file not found in $PATH")}}
	res, err := Build(context.Background(), []string{"gcr.io/p/a:1"}, nil, Options{EnableGcloud: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if res.Dir != "" {
		t.Fatalf("expected no config dir when only source failed, got %q", res.Dir)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "gcloud not found") {
		t.Fatalf("expected gcloud-not-found warning, got %v", res.Warnings)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "token") && strings.Contains(w, "gar") {
			t.Fatalf("warning leaked token-like content: %q", w)
		}
	}
}

func TestBuildSecretPrecedenceOverCloud(t *testing.T) {
	runner := &fakeRunner{outputs: map[string]string{"gcloud": "gar-token"}}
	secretAuths := map[string]DockerAuth{
		"gcr.io": newAuth("secretuser", "secretpass"),
	}
	res, err := Build(context.Background(), []string{"gcr.io/p/a:1"}, secretAuths, Options{EnableGcloud: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	auths := readAuths(t, res.Dir)
	if auths["gcr.io"].Username != "secretuser" {
		t.Fatalf("secret should win over cloud token, got %+v", auths["gcr.io"])
	}
}

func TestBuildEmptyNoDir(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())

	res, err := Build(context.Background(), []string{"nginx:1.25"}, nil, Options{EnableGcloud: true, EnableECR: true, Runner: &fakeRunner{}}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()
	if res.Dir != "" {
		t.Fatalf("expected empty dir for public-only images, got %q", res.Dir)
	}
}

func TestBuildFilePermissions(t *testing.T) {
	runner := &fakeRunner{outputs: map[string]string{"gcloud": "tok"}}
	res, err := Build(context.Background(), []string{"gcr.io/p/a:1"}, nil, Options{EnableGcloud: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	dirInfo, err := os.Stat(res.Dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != fs.FileMode(0o700) {
		t.Fatalf("dir perm = %o, want 700", perm)
	}
	fileInfo, err := os.Stat(filepath.Join(res.Dir, "config.json"))
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != fs.FileMode(0o600) {
		t.Fatalf("config.json perm = %o, want 600", perm)
	}
}

func readAuths(t *testing.T, dir string) map[string]DockerAuth {
	t.Helper()
	if dir == "" {
		t.Fatal("expected a config dir but got empty")
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var cfg DockerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	return cfg.Auths
}

func readRawDockerConfig(t *testing.T, dir string) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal raw config.json: %v", err)
	}
	return raw
}

// envRecordingRunner records the extra environment of each command.
type envRecordingRunner struct {
	fakeRunner
	envs map[string][]string // keyed by "name args..."
}

func (r *envRecordingRunner) RunWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, []byte, error) {
	if r.envs == nil {
		r.envs = map[string][]string{}
	}
	r.envs[name+" "+strings.Join(args, " ")] = append([]string(nil), env...)
	return r.Run(ctx, name, args...)
}

func TestRegistryECRUsesProfile(t *testing.T) {
	runner := &envRecordingRunner{fakeRunner: fakeRunner{outputs: map[string]string{"aws": "ecr-token"}}}
	res, err := Build(context.Background(),
		[]string{"111111111111.dkr.ecr.us-east-1.amazonaws.com/a:1"},
		nil,
		Options{EnableECR: true, AWSProfile: "p", Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()
	env := runner.envs["aws ecr get-login-password --region us-east-1"]
	if len(env) != 1 || env[0] != "AWS_PROFILE=p" {
		t.Fatalf("ecr login env = %v, want AWS_PROFILE=p", env)
	}
}

func TestRegistryAssumesRoleFromProfile(t *testing.T) {
	runner := &envRecordingRunner{fakeRunner: fakeRunner{outputsByArgs: map[string]string{
		"aws sts assume-role --role-arn arn:aws:iam::123456789012:role/R --role-session-name vdr-ecr-auth": `{"Credentials": {"AccessKeyId": "ASIAVDR", "SecretAccessKey": "s", "SessionToken": "t"}}`,
		"aws ecr get-login-password --region us-east-1":                                                    "ecr-token",
	}}}
	res, err := Build(context.Background(),
		[]string{"111111111111.dkr.ecr.us-east-1.amazonaws.com/a:1"},
		nil,
		Options{EnableECR: true, AWSProfile: "p", AWSRoleARN: "arn:aws:iam::123456789012:role/R", Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()
	if env := runner.envs["aws sts assume-role --role-arn arn:aws:iam::123456789012:role/R --role-session-name vdr-ecr-auth"]; len(env) != 1 || env[0] != "AWS_PROFILE=p" {
		t.Fatalf("assume-role env = %v, want the base profile", env)
	}
	if env := strings.Join(runner.envs["aws ecr get-login-password --region us-east-1"], " "); !strings.Contains(env, "AWS_ACCESS_KEY_ID=ASIAVDR") {
		t.Fatalf("ecr login env = %q, want the assumed role's credentials", env)
	}
}

func writeAmbientDockerConfig(t *testing.T, body any) string {
	t.Helper()
	ambientDir := t.TempDir()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal ambient docker config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ambientDir, "config.json"), data, 0o600); err != nil {
		t.Fatalf("write ambient docker config: %v", err)
	}
	t.Setenv("DOCKER_CONFIG", ambientDir)
	return ambientDir
}

func TestBuildPreservesAmbientECRAuthWhileFetchingOtherECRHosts(t *testing.T) {
	crossAccountHost := "232139053174.dkr.ecr.us-gov-west-1.amazonaws.com"
	clusterAddonHost := "013241004608.dkr.ecr.us-gov-west-1.amazonaws.com"
	crossAccountToken := "cross-account-secret-token"

	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]any{
			"https://" + crossAccountHost: map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte("AWS:" + crossAccountToken)),
			},
		},
	})

	runner := &fakeRunner{outputs: map[string]string{"aws": "cluster-role-ecr-token"}}
	var logBuf bytes.Buffer
	logger := log.NewWithWriter(&logBuf, log.LevelDebug)

	images := []string{
		crossAccountHost + "/app/api:v1",
		clusterAddonHost + "/eks/coredns:v1.11.1",
	}
	res, err := Build(context.Background(), images, nil, Options{EnableECR: true, Runner: runner}, logger)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("aws"); got != 1 {
		t.Fatalf("aws called %d times, want 1 (only for %s): %+v", got, clusterAddonHost, runner.calls)
	}

	auths := readAuths(t, res.Dir)
	if got := auths[crossAccountHost]; got.Username != "AWS" || got.Password != crossAccountToken {
		t.Fatalf("cross-account ECR auth was overwritten: got %+v", got)
	}
	if got := auths[clusterAddonHost]; got.Username != "AWS" || got.Password != "cluster-role-ecr-token" {
		t.Fatalf("cluster addon ECR auth = %+v, want cluster-role-ecr-token", got)
	}
	if got := res.Credentials[crossAccountHost]; got.Password != crossAccountToken {
		t.Fatalf("result.Credentials[%s] = %+v, want preserved ambient token", crossAccountHost, got)
	}
	if got := res.Credentials[clusterAddonHost]; got.Password != "cluster-role-ecr-token" {
		t.Fatalf("result.Credentials[%s] = %+v, want cluster-role-ecr-token", clusterAddonHost, got)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "registry: preserving ambient credentials for "+crossAccountHost) {
		t.Fatalf("expected debug log for preserved ambient credentials, got:\n%s", logs)
	}
	if strings.Contains(logs, crossAccountToken) || strings.Contains(logs, "cluster-role-ecr-token") {
		t.Fatalf("debug log leaked token material:\n%s", logs)
	}
}

func TestBuildSkipsAWSCLIWhenAllECRHostsCoveredByAmbientAuth(t *testing.T) {
	crossAccountHost := "232139053174.dkr.ecr.us-gov-west-1.amazonaws.com"
	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]DockerAuth{
			crossAccountHost: newAuth("AWS", "ambient-ecr-token"),
		},
	})

	runner := &fakeRunner{errs: map[string]error{"aws": errors.New("aws should not be called")}}
	res, err := Build(
		context.Background(),
		[]string{crossAccountHost + "/app/api:v1"},
		nil,
		Options{EnableECR: true, AWSRoleARN: "arn:aws-us-gov:iam::111111111111:role/VDR", Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("aws"); got != 0 {
		t.Fatalf("aws called %d times, want 0: %+v", got, runner.calls)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
	auths := readAuths(t, res.Dir)
	if auths[crossAccountHost].Password != "ambient-ecr-token" {
		t.Fatalf("ambient ECR auth = %+v, want ambient-ecr-token", auths[crossAccountHost])
	}
}

func TestBuildEmptyAmbientECREntryDoesNotBlockEnableECR(t *testing.T) {
	ecrHost := "232139053174.dkr.ecr.us-gov-west-1.amazonaws.com"
	otherHost := "other.registry.example.com"
	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]any{
			ecrHost:   map[string]any{},
			otherHost: map[string]any{},
		},
		"credHelpers": map[string]string{
			ecrHost:   "ecr-login",
			otherHost: "custom-helper",
		},
	})

	runner := &fakeRunner{outputs: map[string]string{"aws": "fresh-ecr-token"}}
	res, err := Build(
		context.Background(),
		[]string{ecrHost + "/app/api:v1"},
		nil,
		Options{EnableECR: true, Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("aws"); got != 1 {
		t.Fatalf("aws called %d times, want 1", got)
	}
	auths := readAuths(t, res.Dir)
	if got := auths[ecrHost]; got.Username != "AWS" || got.Password != "fresh-ecr-token" {
		t.Fatalf("expected EnableECR to populate empty ambient entry, got %+v", got)
	}

	raw := readRawDockerConfig(t, res.Dir)
	var credHelpers map[string]string
	if err := json.Unmarshal(raw["credHelpers"], &credHelpers); err != nil {
		t.Fatalf("unmarshal credHelpers: %v", err)
	}
	if _, stillPresent := credHelpers[ecrHost]; stillPresent {
		t.Fatalf("credHelpers still shadows resolved ECR host %s: %v", ecrHost, credHelpers)
	}
	if credHelpers[otherHost] != "custom-helper" {
		t.Fatalf("credHelpers dropped helper for unresolved empty-auth host %s: %v", otherHost, credHelpers)
	}
}

func TestBuildSecretOverridesAmbientAuth(t *testing.T) {
	ecrHost := "232139053174.dkr.ecr.us-gov-west-1.amazonaws.com"
	garHost := "gcr.io"
	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]DockerAuth{
			ecrHost: newAuth("AWS", "ambient-ecr-token"),
			garHost: newAuth("oauth2accesstoken", "ambient-gar-token"),
		},
	})

	secretAuths := map[string]DockerAuth{
		ecrHost: newAuth("secret-ecr-user", "secret-ecr-pass"),
		garHost: newAuth("secret-gar-user", "secret-gar-pass"),
	}
	runner := &fakeRunner{errs: map[string]error{
		"aws":    errors.New("aws should not be called"),
		"gcloud": errors.New("gcloud should not be called"),
	}}

	res, err := Build(
		context.Background(),
		[]string{ecrHost + "/app:1", garHost + "/p/a:1"},
		secretAuths,
		Options{EnableECR: true, EnableGcloud: true, Runner: runner},
		nil,
	)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if runner.countCalls("aws") != 0 || runner.countCalls("gcloud") != 0 {
		t.Fatalf("expected no CLI calls when cluster secrets cover all hosts, got %+v", runner.calls)
	}
	auths := readAuths(t, res.Dir)
	if auths[ecrHost].Username != "secret-ecr-user" || auths[ecrHost].Password != "secret-ecr-pass" {
		t.Fatalf("secret should override ambient ECR auth, got %+v", auths[ecrHost])
	}
	if auths[garHost].Username != "secret-gar-user" || auths[garHost].Password != "secret-gar-pass" {
		t.Fatalf("secret should override ambient GAR auth, got %+v", auths[garHost])
	}
}

func TestBuildPreservesAmbientGARAuthAndFillsEmptyEntries(t *testing.T) {
	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]any{
			"gcr.io":                     newAuth("_json_key", "ambient-gcr-key"),
			"us-central1-docker.pkg.dev": map[string]any{},
		},
		"credHelpers": map[string]string{
			"gcr.io":                     "gcloud",
			"us-central1-docker.pkg.dev": "gcloud",
		},
	})

	runner := &fakeRunner{outputs: map[string]string{"gcloud": "fresh-gar-token"}}
	var logBuf bytes.Buffer
	logger := log.NewWithWriter(&logBuf, log.LevelDebug)

	images := []string{
		"gcr.io/p/a:1",
		"us-central1-docker.pkg.dev/p/r/b:2",
	}
	res, err := Build(context.Background(), images, nil, Options{EnableGcloud: true, Runner: runner}, logger)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("gcloud"); got != 1 {
		t.Fatalf("gcloud called %d times, want 1", got)
	}
	auths := readAuths(t, res.Dir)
	if got := auths["gcr.io"]; got.Username != "_json_key" || got.Password != "ambient-gcr-key" {
		t.Fatalf("ambient gcr.io auth was overwritten: got %+v", got)
	}
	if got := auths["us-central1-docker.pkg.dev"]; got.Username != "oauth2accesstoken" || got.Password != "fresh-gar-token" {
		t.Fatalf("empty ambient GAR entry was not populated: got %+v", got)
	}

	raw := readRawDockerConfig(t, res.Dir)
	if _, stillHasHelpers := raw["credHelpers"]; stillHasHelpers {
		t.Fatalf("expected all resolved credHelpers to be stripped, got %s", raw["credHelpers"])
	}
	if !strings.Contains(logBuf.String(), "registry: preserving ambient credentials for gcr.io") {
		t.Fatalf("expected debug log for preserved gcr.io credentials, got:\n%s", logBuf.String())
	}
}

func TestBuildSkipsGcloudWhenAllGARHostsCoveredByAmbientAuth(t *testing.T) {
	writeAmbientDockerConfig(t, map[string]any{
		"auths": map[string]DockerAuth{
			"gcr.io": newAuth("_json_key", "ambient-gcr-key"),
		},
	})

	runner := &fakeRunner{errs: map[string]error{"gcloud": errors.New("gcloud should not be called")}}
	res, err := Build(context.Background(), []string{"gcr.io/p/a:1"}, nil, Options{EnableGcloud: true, Runner: runner}, nil)
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	defer res.Cleanup()

	if got := runner.countCalls("gcloud"); got != 0 {
		t.Fatalf("gcloud called %d times, want 0", got)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
	auths := readAuths(t, res.Dir)
	if auths["gcr.io"].Password != "ambient-gcr-key" {
		t.Fatalf("ambient gcr.io auth = %+v, want ambient-gcr-key", auths["gcr.io"])
	}
}
