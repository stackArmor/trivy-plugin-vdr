package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/scanner/runtimewasm"
	bolt "go.etcd.io/bbolt"
)

func TestMatchJDKVersion(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		constraint string
		want       bool
	}{
		{name: "older minor vulnerable", version: "17.0.13+11", constraint: ">=17.0.6, <17.0.21.1+2", want: true},
		{name: "patched 4-part version", version: "17.0.21.1+2", constraint: "<17.0.21.1+2", want: false},
		{name: "same release lower build vulnerable", version: "17.0.13+9", constraint: "<17.0.13+11", want: true},
		{name: "same release equal build not vulnerable", version: "17.0.13+11", constraint: "<17.0.13+11", want: false},
		{name: "or constraint matches 21 line", version: "21.0.5+11", constraint: ">=17.0.0, <17.0.21.1+2 || >=21.0.0, <21.0.13.1+2", want: true},
		{name: "different major unaffected", version: "11.0.25+9", constraint: ">=17.0.0, <17.0.21.1+2", want: false},
		{name: "ea build orders before ga build", version: "17.0.13-ea+8", constraint: "<17.0.13+8", want: true},
		{name: "ga build does not order before ea build", version: "17.0.13+8", constraint: "<17.0.13-ea+8", want: false},
		{name: "numeric pre-release compares numerically", version: "17.0.13-2", constraint: "<17.0.13-10", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := matchJDKVersion(tt.version, tt.constraint)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("matchJDKVersion(%q, %q) = %v, want %v", tt.version, tt.constraint, got, tt.want)
			}
		})
	}
}

func TestIsNodeVulnerableAndResolveFixedVersion(t *testing.T) {
	adv := nodeAdvisory{
		VulnerabilityID:    "CVE-2026-111497",
		VulnerableVersions: []string{"22.x", "24.x", "26.x"},
		PatchedVersions:    []string{"^22.23.4", "^24.22.1", "^26.12.1"},
	}

	if !isNodeVulnerable("22.14.0", adv) {
		t.Errorf("expected 22.14.0 to be vulnerable")
	}
	if isNodeVulnerable("22.23.4", adv) {
		t.Errorf("expected 22.23.4 to be patched")
	}
	if isNodeVulnerable("20.19.0", adv) {
		t.Errorf("expected 20.19.0 to be unaffected")
	}
	if !isNodeVulnerable("24.0.0-rc.1", adv) {
		t.Errorf("expected 24.0.0-rc.1 prerelease to be vulnerable")
	}
	if got := resolveNodeFixedVersion("22.14.0", adv.PatchedVersions); got != "22.23.4" {
		t.Errorf("resolveNodeFixedVersion(22.14.0) = %q, want 22.23.4", got)
	}
	if got := resolveNodeFixedVersion("24.10.2", adv.PatchedVersions); got != "24.22.1" {
		t.Errorf("resolveNodeFixedVersion(24.10.2) = %q, want 24.22.1", got)
	}

	if nodeEnvMatchesOS([]string{"win32"}, "linux") {
		t.Errorf("expected win32-only advisory excluded on linux")
	}
	if !nodeEnvMatchesOS([]string{"win32"}, "windows") {
		t.Errorf("expected win32 advisory matched on windows")
	}
	if !nodeEnvMatchesOS([]string{"all"}, "linux") {
		t.Errorf("expected all advisory matched on linux")
	}
}

func TestPrepareRuntimeModuleDirPreservesExistingAndSkipsDuplicateSelf(t *testing.T) {
	existing := t.TempDir()
	userMod := filepath.Join(existing, "other.wasm")
	dupSelf := filepath.Join(existing, runtimewasm.ModuleName+".wasm")
	_ = os.WriteFile(userMod, []byte("wasm"), 0o600)
	_ = os.WriteFile(dupSelf, []byte("standalone"), 0o600)

	dir, cleanup, err := PrepareRuntimeModuleDir(existing)
	if err != nil {
		t.Fatalf("PrepareRuntimeModuleDir failed: %v", err)
	}
	defer cleanup()

	if _, err := os.Stat(filepath.Join(dir, runtimewasm.ModuleFileName)); err != nil {
		t.Fatalf("bundled wasm missing: %v", err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dir, "other.wasm"))
	if err != nil || linkTarget != userMod {
		t.Fatalf("expected symlink for other.wasm -> %q, got %q err=%v", userMod, linkTarget, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, runtimewasm.ModuleName+".wasm")); !os.IsNotExist(err) {
		t.Errorf("expected duplicate standalone %s.wasm to be skipped, got err=%v", runtimewasm.ModuleName, err)
	}
}

func TestUpstreamCollisionGuardsYieldWhenNativeTrivyCoversRuntime(t *testing.T) {
	jdkData, _ := json.Marshal(jdkReleaseResourceData{Version: "17.0.13+11", Implementor: "Amazon.com Inc."})
	nodeData, _ := json.Marshal(nodeRuntimeResourceData{Version: "22.14.0", Source: "header"})

	fallbackIndex := &RuntimeAdvisoryIndex{
		jdkDebianFallback: map[string][]jdkAdvisory{
			"17": {{
				VulnerabilityID:    "CVE-2026-114938",
				FixedVersion:       "17.0.21.1+2",
				VulnerableVersions: []string{"<17.0.21.1+2"},
				PatchedVersions:    []string{"17.0.21.1+2"},
			}},
		},
		nodeAdvisories: []nodeAdvisory{{
			VulnerabilityID:    "CVE-2026-111497",
			VulnerableVersions: []string{"22.x"},
			PatchedVersions:    []string{"^22.23.4"},
		}},
		vulns: map[string]dbVulnerability{
			"CVE-2026-114938": {Severity: "CRITICAL"},
			"CVE-2026-111497": {Severity: "HIGH"},
		},
	}

	t.Run("yields completely when native Trivy already reports vulnerabilities", func(t *testing.T) {
		m := NewRuntimeMatcher(fallbackIndex)
		report := &trivyReport{
			Results: []trivyResult{
				{
					Target:          "usr/local/release",
					Class:           "lang-pkgs",
					Type:            "jdk",
					Vulnerabilities: []trivyVulnerability{{VulnerabilityID: "CVE-2026-114938", InstalledVersion: "17.0.13+11"}},
				},
				{
					Target:          "usr/local/include/node/node_version.h",
					Class:           "lang-pkgs",
					Type:            "node",
					Vulnerabilities: []trivyVulnerability{{VulnerabilityID: "CVE-2026-111497", InstalledVersion: "22.14.0"}},
				},
				{
					Class: "custom",
					CustomResources: []trivyCustomResource{
						{Type: runtimewasm.ResourceTypeJDK, FilePath: "usr/local/release", Data: jdkData},
						{Type: runtimewasm.ResourceTypeNode, FilePath: "usr/local/include/node/node_version.h", Data: nodeData},
					},
				},
			},
		}
		if got := m.MatchReport("example/app:1", report); len(got) != 0 {
			t.Fatalf("expected 0 duplicate findings when native Trivy reported vulns, got %d", len(got))
		}
	})

	t.Run("preserves fallback during transition window when native Trivy detects pkg but trivy-db lacks upstream ecosystem", func(t *testing.T) {
		m := NewRuntimeMatcher(fallbackIndex)
		report := &trivyReport{
			Results: []trivyResult{
				{
					Target:   "usr/local/release",
					Class:    "lang-pkgs",
					Type:     "jdk",
					Packages: []trivyPackage{{ID: "openjdk@17.0.13+11"}},
				},
				{
					Class: "custom",
					CustomResources: []trivyCustomResource{
						{Type: runtimewasm.ResourceTypeJDK, FilePath: "usr/local/release", Data: jdkData},
					},
				},
			},
		}
		got := m.MatchReport("example/app:1", report)
		if len(got) != 1 || got[0].ID != "CVE-2026-114938" {
			t.Fatalf("expected fallback finding during transition window, got %+v", got)
		}
	})

	t.Run("yields when native Trivy reports 0 vulns AND trivy-db has authoritative upstream advisories", func(t *testing.T) {
		upstreamIndex := &RuntimeAdvisoryIndex{
			jdkUpstream: []jdkAdvisory{{
				VulnerabilityID:    "CVE-2026-114938",
				VulnerableVersions: []string{"<17.0.21.1+2"},
			}},
			nodeAdvisories: []nodeAdvisory{{
				VulnerabilityID:    "CVE-2026-111497",
				VulnerableVersions: []string{"22.x"},
			}},
			nodeFromTrivyDB: true,
			vulns:           fallbackIndex.vulns,
		}
		m := NewRuntimeMatcher(upstreamIndex)
		report := &trivyReport{
			Results: []trivyResult{
				{Target: "usr/local/release", Class: "lang-pkgs", Type: "jdk", Packages: []trivyPackage{{ID: "openjdk@17.0.13+11"}}},
				{Target: "usr/local/include/node/node_version.h", Class: "lang-pkgs", Type: "node", Packages: []trivyPackage{{ID: "node@22.14.0"}}},
				{
					Class: "custom",
					CustomResources: []trivyCustomResource{
						{Type: runtimewasm.ResourceTypeJDK, FilePath: "usr/local/release", Data: jdkData},
						{Type: runtimewasm.ResourceTypeNode, FilePath: "usr/local/include/node/node_version.h", Data: nodeData},
					},
				},
			},
		}
		if got := m.MatchReport("example/app:1", report); len(got) != 0 {
			t.Fatalf("expected 0 findings when upstream DB + native Trivy are active, got %+v", got)
		}
	})
}

type wasmFailSafeMockRunner struct {
	calls [][]string
}

func (m *wasmFailSafeMockRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	m.calls = append(m.calls, append([]string(nil), args...))
	if slices.Contains(args, "--module-dir") {
		return nil, []byte("FATAL WASM module init error: unsupported api_version"), errors.New("exit status 1")
	}
	return []byte(`{"Results":[]}`), nil, nil
}

func TestTrivyRunnerFailSafeDisablesWASMOnModuleErrorAndRetries(t *testing.T) {
	mock := &wasmFailSafeMockRunner{}
	runner := TrivyRunner{
		ModuleDir:     "/tmp/fake-modules",
		CommandRunner: mock,
	}.WithRuntimeFailSafe()

	// First scan hits WASM error -> retries automatically without --module-dir and succeeds.
	if _, err := runner.ScanImage(context.Background(), "example/img:1", time.Minute); err != nil {
		t.Fatalf("expected fail-safe retry to succeed, got error: %v", err)
	}
	if len(mock.calls) != 2 {
		t.Fatalf("expected 2 trivy invocations (failed wasm + clean retry), got %d", len(mock.calls))
	}
	if !slices.Contains(mock.calls[0], "--module-dir") || slices.Contains(mock.calls[1], "--module-dir") {
		t.Fatalf("unexpected --module-dir args across calls: %v", mock.calls)
	}

	// Subsequent scan should immediately omit --module-dir without failing first.
	if _, err := runner.ScanImage(context.Background(), "example/img:2", time.Minute); err != nil {
		t.Fatalf("second scan failed: %v", err)
	}
	if len(mock.calls) != 3 || slices.Contains(mock.calls[2], "--module-dir") {
		t.Fatalf("expected subsequent scan to skip --module-dir, calls=%v", mock.calls)
	}
}

func TestLoadRuntimeAdvisoryIndexAndMatchJDKAndNode(t *testing.T) {
	cacheDir := t.TempDir()
	dbDir := filepath.Join(cacheDir, "db")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatalf("mkdir db: %v", err)
	}
	dbPath := filepath.Join(dbDir, "trivy.db")
	db, err := bolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatalf("create synthetic trivy.db: %v", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		ds, _ := tx.CreateBucket([]byte("data-source"))
		_ = ds.Put([]byte("debian 12"), []byte(`{"ID":"debian","Name":"Debian Security Tracker","URL":"https://salsa.debian.org/security-tracker-team/security-tracker"}`))

		deb12, _ := tx.CreateBucket([]byte("debian 12"))
		jdk17, _ := deb12.CreateBucket([]byte("openjdk-17"))
		_ = jdk17.Put([]byte("CVE-2026-21925"), []byte(`{"FixedVersion":"1:17.0.18+8-1~deb12u1"}`))
		_ = jdk17.Put([]byte("CVE-2026-114938"), []byte(`{"Status":2}`))
		_ = jdk17.Put([]byte("CVE-2024-00001"), []byte(`{"FixedVersion":"17.0.10+7-1"}`))

		vulns, _ := tx.CreateBucket([]byte("vulnerability"))
		_ = vulns.Put([]byte("CVE-2026-21925"), []byte(`{"Title":"OpenJDK vuln","Severity":"HIGH","VendorSeverity":{"nvd":3,"debian":2}}`))
		_ = vulns.Put([]byte("CVE-2026-114938"), []byte(`{"Title":"Java4Shell","Severity":"CRITICAL","VendorSeverity":{"nvd":4}}`))
		_ = vulns.Put([]byte("CVE-2026-111497"), []byte(`{"Title":"Node Brotli RCE","Severity":"HIGH","VendorSeverity":{"nvd":3}}`))
		return nil
	})
	_ = db.Close()
	if err != nil {
		t.Fatalf("populate synthetic trivy.db: %v", err)
	}

	nodeCacheDir := filepath.Join(cacheDir, "node-security-wg")
	_ = os.MkdirAll(nodeCacheDir, 0o755)
	_ = os.WriteFile(filepath.Join(nodeCacheDir, "index.json"), []byte(`{
		"1":{"cve":["CVE-2026-111497"],"vulnerable":"22.x || 24.x","patched":"^22.23.4 || ^24.22.1","severity":"high","description":"Node Brotli RCE"},
		"2":{"cve":["CVE-2026-999999"],"vulnerable":"22.x","patched":"^22.20.0","severity":"medium","description":"OS deduped"}
	}`), 0o600)

	idx, err := LoadRuntimeAdvisoryIndex(context.Background(), cacheDir, RuntimeAdvisoryOptions{})
	if err != nil {
		t.Fatalf("LoadRuntimeAdvisoryIndex failed: %v", err)
	}
	if idx.JDKAdvisoryCount() != 3 || idx.NodeAdvisoryCount() != 2 {
		t.Fatalf("unexpected counts jdk=%d node=%d", idx.JDKAdvisoryCount(), idx.NodeAdvisoryCount())
	}

	matcher := NewRuntimeMatcher(idx)
	jdkData, _ := json.Marshal(jdkReleaseResourceData{Version: "17.0.13+11", Implementor: "Amazon.com Inc."})
	nodeHdrData, _ := json.Marshal(nodeRuntimeResourceData{Version: "22.14.0", Source: "header"})
	nodeBinData, _ := json.Marshal(nodeRuntimeResourceData{Version: "22.14.0", Source: "binary"})

	report := &trivyReport{
		Results: []trivyResult{
			{
				Target: "debian 12",
				Class:  "os-pkgs",
				Type:   "debian",
				Vulnerabilities: []trivyVulnerability{
					{VulnerabilityID: "CVE-2026-21925", PkgName: "openjdk-17-jre-headless"},
					{VulnerabilityID: "CVE-2026-999999", PkgName: "nodejs"},
				},
			},
			{
				Class: "custom",
				CustomResources: []trivyCustomResource{
					{Type: runtimewasm.ResourceTypeJDK, FilePath: "opt/java/openjdk/release", Data: jdkData},
					{Type: runtimewasm.ResourceTypeNode, FilePath: "usr/local/bin/node", Data: nodeBinData},
					{Type: runtimewasm.ResourceTypeNode, FilePath: "usr/local/include/node/node_version.h", Data: nodeHdrData},
				},
			},
		},
	}

	findings := matcher.MatchReport("example/app:1", report)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
}

func TestLoadNodeSecurityWGAdvisoriesFetchesAndCaches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"10":{"cve":["CVE-2026-106073"],"vulnerable":"22.x","patched":"^22.23.4","severity":"low","description":"test"}}`))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	advs, _, err := loadNodeSecurityWGAdvisories(context.Background(), cacheDir, srv.URL, false)
	if err != nil {
		t.Fatalf("loadNodeSecurityWGAdvisories failed: %v", err)
	}
	if len(advs) != 1 || advs[0].VulnerabilityID != "CVE-2026-106073" {
		t.Fatalf("unexpected advisories: %+v", advs)
	}
}

func TestCorrettoVendorRevisionAndJlinkModuleFiltering(t *testing.T) {
	dsAmazon := &trivyDataSource{ID: "amazon", Name: "Amazon Linux Security Center"}
	idx := &RuntimeAdvisoryIndex{
		jdkCorretto: map[string][]jdkAdvisory{
			"8": {{
				VulnerabilityID: "CVE-2025-21587",
				FixedVersion:    "8.0.452+9-2",
				DataSource:      dsAmazon,
			}},
			"17": {
				{VulnerabilityID: "CVE-2026-114938", FixedVersion: "17.0.21.1+2-1", DataSource: dsAmazon},
				{VulnerabilityID: "CVE-2026-91415", FixedVersion: "17.0.21+10-1", DataSource: dsAmazon},
			},
		},
		vulns: map[string]dbVulnerability{
			"CVE-2025-21587":  {Severity: "HIGH", Description: "Vulnerability in Oracle Java SE (component: JSSE)."},
			"CVE-2026-114938": {Severity: "CRITICAL", Description: "Vulnerability in Oracle Java SE (component: Hotspot)."},
			"CVE-2026-91415":  {Severity: "HIGH", Description: "Vulnerability in Oracle Java SE (component: 2D)."},
		},
	}

	m := NewRuntimeMatcher(idx)
	c8Rev1, _ := json.Marshal(jdkReleaseResourceData{
		Version: "8.0.452+9", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-8.452.09.1",
	})
	c8Rev2, _ := json.Marshal(jdkReleaseResourceData{
		Version: "8.0.452+9", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-8.452.09.2",
	})
	c17Jlink, _ := json.Marshal(jdkReleaseResourceData{
		Version: "17.0.13+11", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.13.11.1",
		Modules: []string{"java.base", "java.logging"},
	})
	c17Full, _ := json.Marshal(jdkReleaseResourceData{
		Version: "17.0.13+11", Implementor: "Amazon.com Inc.", ImplementorVersion: "Corretto-17.0.13.11.1",
		Modules: []string{"java.base", "java.desktop"},
	})

	// Corretto 8 rev 1 vulnerable, rev 2 patched
	if got := m.MatchReport("img/c8:rev1", &trivyReport{Results: []trivyResult{{Class: "custom", CustomResources: []trivyCustomResource{{Type: runtimewasm.ResourceTypeJDK, FilePath: "opt/jdk/release", Data: c8Rev1}}}}}); len(got) != 1 || got[0].InstalledVersion != "8.0.452+9-1" {
		t.Fatalf("expected c8 rev1 vulnerable, got %+v", got)
	}
	if got := m.MatchReport("img/c8:rev2", &trivyReport{Results: []trivyResult{{Class: "custom", CustomResources: []trivyCustomResource{{Type: runtimewasm.ResourceTypeJDK, FilePath: "opt/jdk/release", Data: c8Rev2}}}}}); len(got) != 0 {
		t.Fatalf("expected c8 rev2 patched (0 findings), got %+v", got)
	}

	// jlink without java.desktop omits 2D CVE-2026-91415 while keeping Hotspot CVE-2026-114938
	if got := m.MatchReport("img/c17:jlink", &trivyReport{Results: []trivyResult{{Class: "custom", CustomResources: []trivyCustomResource{{Type: runtimewasm.ResourceTypeJDK, FilePath: "opt/jdk/release", Data: c17Jlink}}}}}); len(got) != 1 || got[0].ID != "CVE-2026-114938" {
		t.Fatalf("expected jlink to only report Hotspot CVE-2026-114938, got %+v", got)
	}
	// full JDK with java.desktop reports both
	if got := m.MatchReport("img/c17:full", &trivyReport{Results: []trivyResult{{Class: "custom", CustomResources: []trivyCustomResource{{Type: runtimewasm.ResourceTypeJDK, FilePath: "opt/jdk/release", Data: c17Full}}}}}); len(got) != 2 {
		t.Fatalf("expected full JDK to report 2 findings, got %+v", got)
	}
}
