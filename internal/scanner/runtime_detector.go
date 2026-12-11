package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/scanner/runtimewasm"
	bolt "go.etcd.io/bbolt"
)

type trivyCustomResource struct {
	Type     string          `json:"Type"`
	FilePath string          `json:"FilePath"`
	Layer    struct {
		Digest string `json:"Digest"`
		DiffID string `json:"DiffID"`
	} `json:"Layer"`
	Data json.RawMessage `json:"Data"`
}

type jdkReleaseResourceData struct {
	Version            string   `json:"version"`
	JavaVersion        string   `json:"java_version"`
	RuntimeVersion     string   `json:"runtime_version"`
	Implementor        string   `json:"implementor"`
	ImplementorVersion string   `json:"implementor_version"`
	Modules            []string `json:"modules"`
}

// PrepareRuntimeModuleDir writes the embedded runtime detector WASM module
// (OpenJDK release + Node.js header/ELF from vennemp/trivy-runtime-detector)
// into a temporary directory suitable for Trivy's --module-dir flag. Any
// existing .wasm modules in existingDir (or TRIVY_MODULE_DIR / ~/.trivy/modules
// when empty) are symlinked so user-installed modules are preserved.
func PrepareRuntimeModuleDir(existingDir string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "vdr-trivy-modules-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create runtime module dir: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(dir)
	}

	if existingDir == "" {
		existingDir = defaultTrivyModuleDir()
	}
	if existingDir != "" {
		if entries, readErr := os.ReadDir(existingDir); readErr == nil {
			for _, entry := range entries {
				name := entry.Name()
				// Skip any standalone copy of trivy-runtime-detector to avoid duplicate WASM registration.
				if entry.IsDir() || filepath.Ext(name) != ".wasm" ||
					name == runtimewasm.ModuleFileName || name == runtimewasm.ModuleName+".wasm" {
					continue
				}
				src := filepath.Join(existingDir, name)
				dst := filepath.Join(dir, name)
				_ = os.Symlink(src, dst)
			}
		}
	}

	wasmPath := filepath.Join(dir, runtimewasm.ModuleFileName)
	if err := os.WriteFile(wasmPath, runtimewasm.ModuleBytes, 0o600); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("write bundled runtime WASM module: %w", err)
	}
	return dir, cleanup, nil
}

func defaultTrivyModuleDir() string {
	if env := strings.TrimSpace(os.Getenv("TRIVY_MODULE_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".trivy", "modules")
}

// looksLikeWASMModuleError reports whether a Trivy scan error was caused by an
// unsupported --module-dir flag or WASM module load/ABI/runtime failure. Used
// by TrivyRunner's automatic fail-safe so an upstream Trivy upgrade can never
// break scans.
func looksLikeWASMModuleError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, sig := range []string{
		"unknown flag: --module-dir",
		"wasm module error",
		"wasm module init error",
		"module load error",
		"module compile error",
		"module init error",
		"wasi init error",
		"wasm function",
	} {
		if strings.Contains(msg, sig) {
			return true
		}
	}
	return false
}

// dbVulnerability mirrors Trivy DB's "vulnerability" bucket JSON format.
type dbVulnerability struct {
	Title            string                 `json:"Title"`
	Description      string                 `json:"Description"`
	Severity         string                 `json:"Severity"`
	CweIDs           []string               `json:"CweIDs"`
	VendorSeverity   map[string]int         `json:"VendorSeverity"`
	CVSS             map[string]dbCVSSValue `json:"CVSS"`
	References       []string               `json:"References"`
	PublishedDate    *time.Time             `json:"PublishedDate"`
	LastModifiedDate *time.Time             `json:"LastModifiedDate"`
}

type dbCVSSValue struct {
	V2Vector  string  `json:"V2Vector"`
	V3Vector  string  `json:"V3Vector"`
	V40Vector string  `json:"V40Vector"`
	V2Score   float64 `json:"V2Score"`
	V3Score   float64 `json:"V3Score"`
	V40Score  float64 `json:"V40Score"`
}

type dbRawAdvisory struct {
	VendorIDs          []string `json:"VendorIDs"`
	Severity           int      `json:"Severity"`
	Status             int      `json:"Status"`
	FixedVersion       string   `json:"FixedVersion"`
	VulnerableVersions []string `json:"VulnerableVersions"`
	PatchedVersions    []string `json:"PatchedVersions"`
	UnaffectedVersions []string `json:"UnaffectedVersions"`
}

// RuntimeAdvisoryOptions configures optional advisory feed fetching/caching.
type RuntimeAdvisoryOptions struct {
	NodeFeedURL     string
	ForceRefresh    bool
	SkipNodeNetwork bool
	Logger          *log.Logger
}

// RuntimeAdvisoryIndex holds preloaded OpenJDK and Node.js core runtime
// advisories and vulnerability details so concurrent image scans require zero
// BoltDB locking or external network calls per image.
type RuntimeAdvisoryIndex struct {
	jdkUpstream       []jdkAdvisory
	jdkDebianFallback map[string][]jdkAdvisory
	jdkCorretto       map[string][]jdkAdvisory

	nodeAdvisories  []nodeAdvisory
	nodeFromTrivyDB bool
	nodeSource      string

	vulns map[string]dbVulnerability
}

// LoadRuntimeAdvisoryIndex reads OpenJDK advisories (preferring upstream
// openjdk::, falling back to Debian openjdk-*) and Node.js core advisories
// (preferring upstream node:: in trivy.db, then cached/fetched nodejs/security-wg
// core index hydrated with trivy.db metadata).
func LoadRuntimeAdvisoryIndex(ctx context.Context, cacheDir string, opts RuntimeAdvisoryOptions) (*RuntimeAdvisoryIndex, error) {
	dbPath := resolveTrivyDBPath(cacheDir)
	if dbPath == "" {
		return nil, fmt.Errorf("trivy.db not found in cache dir %q", cacheDir)
	}
	db, err := bolt.Open(dbPath, 0o400, &bolt.Options{
		ReadOnly: true,
		Timeout:  5 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("open trivy.db (%s): %w", dbPath, err)
	}
	defer db.Close()

	idx := &RuntimeAdvisoryIndex{
		jdkDebianFallback: make(map[string][]jdkAdvisory),
		jdkCorretto:       make(map[string][]jdkAdvisory),
		vulns:             make(map[string]dbVulnerability),
	}

	cveIDs := make(map[string]struct{})
	var nodeFeedVulns map[string]dbVulnerability

	err = db.View(func(tx *bolt.Tx) error {
		dsBucket := tx.Bucket([]byte("data-source"))
		readDataSource := func(rootName string) *trivyDataSource {
			if dsBucket == nil {
				return nil
			}
			raw := dsBucket.Get([]byte(rootName))
			if len(raw) == 0 {
				return nil
			}
			var ds trivyDataSource
			if json.Unmarshal(raw, &ds) != nil {
				return nil
			}
			return &ds
		}

		// 1. OpenJDK upstream openjdk::* buckets (future trivy-db).
		forEachLangPrefixBucket(tx, "openjdk::", "openjdk", func(rootName, cveID string, raw dbRawAdvisory) {
			idx.jdkUpstream = append(idx.jdkUpstream, jdkAdvisory{
				VulnerabilityID:    cveID,
				VendorIDs:          raw.VendorIDs,
				Severity:           raw.Severity,
				Status:             raw.Status,
				FixedVersion:       raw.FixedVersion,
				VulnerableVersions: raw.VulnerableVersions,
				PatchedVersions:    raw.PatchedVersions,
				UnaffectedVersions: raw.UnaffectedVersions,
				DataSource:         readDataSource(rootName),
			})
			cveIDs[cveID] = struct{}{}
		})

		// 2. OpenJDK Debian fallback when openjdk:: is empty.
		if len(idx.jdkUpstream) == 0 {
			for _, line := range []struct {
				major   string
				release string
				pkgName string
			}{
				{"8", "10", "openjdk-8"},
				{"11", "11", "openjdk-11"},
				{"17", "12", "openjdk-17"},
				{"21", "13", "openjdk-21"},
				{"25", "13", "openjdk-25"},
			} {
				rootName := "debian " + line.release
				root := tx.Bucket([]byte(rootName))
				if root == nil {
					continue
				}
				pkgBucket := root.Bucket([]byte(line.pkgName))
				if pkgBucket == nil {
					continue
				}
				ds := readDataSource(rootName)
				if ds == nil {
					ds = &trivyDataSource{
						ID:   "debian",
						Name: "Debian Security Tracker",
						URL:  "https://salsa.debian.org/security-tracker-team/security-tracker",
					}
				}
				var list []jdkAdvisory
				_ = pkgBucket.ForEach(func(cveKey, val []byte) error {
					if len(val) == 0 {
						return nil
					}
					var raw dbRawAdvisory
					if json.Unmarshal(val, &raw) != nil {
						return nil
					}
					cveID := string(cveKey)
					adv := convertDebianJDKAdvisory(jdkAdvisory{
						VulnerabilityID: cveID,
						VendorIDs:       raw.VendorIDs,
						Severity:        raw.Severity,
						Status:          raw.Status,
						FixedVersion:    raw.FixedVersion,
						DataSource:      ds,
					})
					list = append(list, adv)
					cveIDs[cveID] = struct{}{}
					return nil
				})
				sort.Slice(list, func(i, j int) bool {
					return list[i].VulnerabilityID < list[j].VulnerabilityID
				})
				idx.jdkDebianFallback[line.major] = list
			}
		}

		// 2b. Amazon Corretto vendor advisories from AL2023 (preferred) + AL2 (historical).
		for _, line := range []struct {
			major string
			pkg   string
		}{
			{"8", "java-1.8.0-amazon-corretto"},
			{"11", "java-11-amazon-corretto"},
			{"17", "java-17-amazon-corretto"},
			{"21", "java-21-amazon-corretto"},
			{"22", "java-22-amazon-corretto"},
			{"23", "java-23-amazon-corretto"},
			{"24", "java-24-amazon-corretto"},
			{"25", "java-25-amazon-corretto"},
			{"26", "java-26-amazon-corretto"},
			{"27", "java-27-amazon-corretto"},
		} {
			byCVE := make(map[string]jdkAdvisory)
			for _, osBucket := range []string{"amazon linux 2023", "amazon linux 2"} {
				root := tx.Bucket([]byte(osBucket))
				if root == nil {
					continue
				}
				pkgBucket := root.Bucket([]byte(line.pkg))
				if pkgBucket == nil {
					continue
				}
				ds := readDataSource(osBucket)
				if ds == nil {
					ds = &trivyDataSource{
						ID:   "amazon",
						Name: "Amazon Linux Security Center",
						URL:  "https://alas.aws.amazon.com/",
					}
				}
				_ = pkgBucket.ForEach(func(cveKey, val []byte) error {
					if len(val) == 0 {
						return nil
					}
					cveID := string(cveKey)
					if _, exists := byCVE[cveID]; exists {
						return nil
					}
					var raw dbRawAdvisory
					if json.Unmarshal(val, &raw) != nil || raw.FixedVersion == "" {
						return nil
					}
					cv, ok := parseCorrettoRPMVersion(raw.FixedVersion)
					if !ok {
						return nil
					}
					byCVE[cveID] = jdkAdvisory{
						VulnerabilityID: cveID,
						VendorIDs:       raw.VendorIDs,
						Severity:        raw.Severity,
						Status:          raw.Status,
						FixedVersion:    cv.String(),
						DataSource:      ds,
					}
					cveIDs[cveID] = struct{}{}
					return nil
				})
			}
			if len(byCVE) > 0 {
				list := make([]jdkAdvisory, 0, len(byCVE))
				for _, adv := range byCVE {
					list = append(list, adv)
				}
				sort.Slice(list, func(i, j int) bool {
					return list[i].VulnerabilityID < list[j].VulnerabilityID
				})
				idx.jdkCorretto[line.major] = list
			}
		}

		// 3. Node.js upstream node::* buckets (future trivy-db PR #683).
		forEachLangPrefixBucket(tx, "node::", "node", func(rootName, cveID string, raw dbRawAdvisory) {
			idx.nodeAdvisories = append(idx.nodeAdvisories, nodeAdvisory{
				VulnerabilityID:    cveID,
				VendorIDs:          raw.VendorIDs,
				Severity:           raw.Severity,
				Status:             raw.Status,
				VulnerableVersions: raw.VulnerableVersions,
				PatchedVersions:    raw.PatchedVersions,
				UnaffectedVersions: raw.UnaffectedVersions,
				DataSource:         readDataSource(rootName),
			})
			cveIDs[cveID] = struct{}{}
		})
		if len(idx.nodeAdvisories) > 0 {
			idx.nodeFromTrivyDB = true
			idx.nodeSource = "trivy.db (node::)"
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read trivy.db (%s): %w", dbPath, err)
	}

	// 4. If upstream node:: is absent in trivy.db, load nodejs/security-wg core index.
	if len(idx.nodeAdvisories) == 0 && !opts.SkipNodeNetwork {
		nodeAdvs, feedVulns, nodeErr := loadNodeSecurityWGAdvisories(ctx, cacheDir, opts.NodeFeedURL, opts.ForceRefresh)
		if nodeErr != nil {
			if opts.Logger != nil {
				opts.Logger.Warn("could not load nodejs/security-wg core advisories (%v); Node.js runtime CVE matching disabled", nodeErr)
			}
		} else {
			idx.nodeAdvisories = nodeAdvs
			idx.nodeSource = "nodejs/security-wg"
			nodeFeedVulns = feedVulns
			for _, adv := range nodeAdvs {
				cveIDs[adv.VulnerabilityID] = struct{}{}
			}
		}
	}

	// 5. Hydrate all referenced CVE details from trivy.db's "vulnerability" bucket.
	err = db.View(func(tx *bolt.Tx) error {
		vulnBucket := tx.Bucket([]byte("vulnerability"))
		for cveID := range cveIDs {
			var dbV dbVulnerability
			if vulnBucket != nil {
				if raw := vulnBucket.Get([]byte(cveID)); len(raw) > 0 {
					_ = json.Unmarshal(raw, &dbV)
				}
			}
			if feedV, ok := nodeFeedVulns[cveID]; ok {
				idx.vulns[cveID] = mergeNodeVulnMetadata(dbV, feedV)
			} else if dbV.Title != "" || dbV.Description != "" || dbV.Severity != "" || len(dbV.VendorSeverity) > 0 || len(dbV.CVSS) > 0 {
				idx.vulns[cveID] = dbV
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("hydrate vulnerabilities from trivy.db (%s): %w", dbPath, err)
	}

	return idx, nil
}

func forEachLangPrefixBucket(tx *bolt.Tx, prefixStr, pkgName string, fn func(rootName, cveID string, raw dbRawAdvisory)) {
	prefix := []byte(prefixStr)
	c := tx.Cursor()
	for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
		rootName := string(k)
		root := tx.Bucket(k)
		if root == nil {
			continue
		}
		pkgBucket := root.Bucket([]byte(pkgName))
		if pkgBucket == nil {
			continue
		}
		_ = pkgBucket.ForEach(func(cveKey, val []byte) error {
			if len(val) == 0 {
				return nil
			}
			var raw dbRawAdvisory
			if json.Unmarshal(val, &raw) != nil {
				return nil
			}
			fn(rootName, string(cveKey), raw)
			return nil
		})
	}
}

func resolveTrivyDBPath(cacheDir string) string {
	var candidates []string
	if cacheDir != "" {
		candidates = append(candidates, filepath.Join(cacheDir, "db", "trivy.db"))
	}
	if userCache, err := os.UserCacheDir(); err == nil && userCache != "" {
		candidates = append(candidates, filepath.Join(userCache, "trivy", "db", "trivy.db"))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func (idx *RuntimeAdvisoryIndex) hasUpstreamJDKAdvisories() bool {
	return idx != nil && len(idx.jdkUpstream) > 0
}

func (idx *RuntimeAdvisoryIndex) hasUpstreamNodeAdvisories() bool {
	return idx != nil && idx.nodeFromTrivyDB
}

func (idx *RuntimeAdvisoryIndex) jdkAdvisoriesForVersion(ver string) []jdkAdvisory {
	if idx == nil {
		return nil
	}
	if len(idx.jdkUpstream) > 0 {
		return idx.jdkUpstream
	}
	major := jdkMajorVersion(ver)
	return idx.jdkDebianFallback[major]
}

// JDKAdvisoryCount returns the total number of loaded OpenJDK advisories.
func (idx *RuntimeAdvisoryIndex) JDKAdvisoryCount() int {
	if idx == nil {
		return 0
	}
	if len(idx.jdkUpstream) > 0 {
		return len(idx.jdkUpstream)
	}
	total := 0
	for _, list := range idx.jdkDebianFallback {
		total += len(list)
	}
	return total
}

// NodeAdvisoryCount returns the total number of loaded Node.js core advisories.
func (idx *RuntimeAdvisoryIndex) NodeAdvisoryCount() int {
	if idx == nil {
		return 0
	}
	return len(idx.nodeAdvisories)
}

// NodeSource returns a human-readable label for the Node.js advisory source.
func (idx *RuntimeAdvisoryIndex) NodeSource() string {
	if idx == nil || idx.nodeSource == "" {
		return "none"
	}
	return idx.nodeSource
}

func jdkMajorVersion(ver string) string {
	major, _, _ := strings.Cut(ver, ".")
	major, _, _ = strings.Cut(major, "-")
	major, _, _ = strings.Cut(major, "+")
	return major
}

// RuntimeDetection records a detected unpackaged runtime for summary logging.
type RuntimeDetection struct {
	Runtime      string // "jdk" or "node"
	Image        string
	FilePath     string
	Version      string
	Detail       string // implementor for JDK, "header"/"binary" for Node
	Findings     int
	Deduped      int
	YieldedToTrivy bool
}

// RuntimeMatcher matches WASM-detected OpenJDK and Node.js runtimes against
// preloaded advisories and tracks run-wide visibility metrics.
type RuntimeMatcher struct {
	index      *RuntimeAdvisoryIndex
	mu         sync.Mutex
	detections []RuntimeDetection
	added      int
	deduped    int
	yielded    int
}

func NewRuntimeMatcher(index *RuntimeAdvisoryIndex) *RuntimeMatcher {
	return &RuntimeMatcher{index: index}
}

func (m *RuntimeMatcher) LogSummary(logger *log.Logger) {
	if m == nil || logger == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	images := make(map[string]struct{}, len(m.detections))
	jdkCount, nodeCount := 0, 0
	for _, d := range m.detections {
		images[d.Image] = struct{}{}
		if d.Runtime == "jdk" {
			jdkCount++
		} else if d.Runtime == "node" {
			nodeCount++
		}
	}
	logger.Info("Runtime WASM detector (%s): %d runtimes (%d jdk, %d node) across %d images, %d findings added, %d deduplicated against OS/native, %d yielded to native Trivy",
		runtimewasm.ModuleVersion, len(m.detections), jdkCount, nodeCount, len(images), m.added, m.deduped, m.yielded)
	for _, d := range m.detections {
		detail := d.Detail
		if detail == "" {
			detail = "unknown"
		}
		if d.YieldedToTrivy {
			logger.Info("  %s runtime (yielded to native Trivy): image=%s path=%s version=%s detail=%q",
				strings.ToUpper(d.Runtime), d.Image, d.FilePath, d.Version, detail)
			continue
		}
		logger.Info("  %s runtime: image=%s path=%s version=%s detail=%q findings=%d deduped=%d",
			strings.ToUpper(d.Runtime), d.Image, d.FilePath, d.Version, detail, d.Findings, d.Deduped)
	}
}

type nativeRuntimeCoverage struct {
	targetsWithPkgs  map[string]bool
	targetsWithVulns map[string]bool
	versionsWithPkgs  map[string]bool
	versionsWithVulns map[string]bool
	cves             map[string]bool
}

func newNativeRuntimeCoverage() nativeRuntimeCoverage {
	return nativeRuntimeCoverage{
		targetsWithPkgs:   make(map[string]bool),
		targetsWithVulns:  make(map[string]bool),
		versionsWithPkgs:  make(map[string]bool),
		versionsWithVulns: make(map[string]bool),
		cves:              make(map[string]bool),
	}
}

func (c *nativeRuntimeCoverage) record(res trivyResult) {
	target := strings.TrimPrefix(res.Target, "/")
	if target != "" {
		c.targetsWithPkgs[target] = true
		if len(res.Vulnerabilities) > 0 {
			c.targetsWithVulns[target] = true
		}
	}
	for _, p := range res.Packages {
		if _, ver, ok := strings.Cut(p.ID, "@"); ok && ver != "" {
			c.versionsWithPkgs[ver] = true
		}
	}
	for _, v := range res.Vulnerabilities {
		c.cves[v.VulnerabilityID] = true
		if v.InstalledVersion != "" {
			c.versionsWithPkgs[v.InstalledVersion] = true
			c.versionsWithVulns[v.InstalledVersion] = true
		}
	}
}

// shouldYield reports whether native Trivy has already fully handled this runtime:
//  1. Native Trivy emitted vulnerabilities for this target or version, OR
//  2. Native Trivy detected this target or version AND trivy.db already carries
//     upstream advisories for this runtime ecosystem (meaning 0 vulns is authoritative).
//
// When upstream merges the analyzer PR before trivy-db populates advisories,
// native Trivy emits 0 vulns with empty upstream DB buckets; returning false
// preserves fallback CVE matching during that transition window without duplicates.
func (c nativeRuntimeCoverage) shouldYield(target, version string, hasUpstreamDB bool) bool {
	if c.targetsWithVulns[target] || c.versionsWithVulns[version] {
		return true
	}
	if hasUpstreamDB && (c.targetsWithPkgs[target] || c.versionsWithPkgs[version]) {
		return true
	}
	return false
}

// MatchReport converts WASM-detected jdk-release and node-runtime CustomResources
// into model.Findings, cleanly yielding to native Trivy once upstream runtime
// analyzers + advisories land, and deduplicating against OS-packaged runtimes.
func (m *RuntimeMatcher) MatchReport(image string, report *trivyReport) []model.Finding {
	if m == nil || m.index == nil || report == nil {
		return nil
	}

	nativeJDK := newNativeRuntimeCoverage()
	nativeNode := newNativeRuntimeCoverage()
	osJDKCVEs := make(map[string]map[string]bool) // major -> cveID -> true
	osNodeCVEs := make(map[string]bool)

	for _, res := range report.Results {
		switch res.Type {
		case "jdk":
			nativeJDK.record(res)
		case "node":
			nativeNode.record(res)
		}
		if res.Class == "os-pkgs" {
			for _, v := range res.Vulnerabilities {
				if major := osOpenJDKMajor(v.PkgName); major != "" {
					if osJDKCVEs[major] == nil {
						osJDKCVEs[major] = make(map[string]bool)
					}
					osJDKCVEs[major][v.VulnerabilityID] = true
				}
				if osNodePackageMatches(v.PkgName) {
					osNodeCVEs[v.VulnerabilityID] = true
				}
			}
		}
	}

	var out []model.Finding
	seenJDKTargetVer := make(map[string]bool)

	type candidateNode struct {
		filePath string
		version  string
		source   string
	}
	var nodeCandidates []candidateNode

	for _, res := range report.Results {
		if res.Class != "custom" {
			continue
		}
		for _, cr := range res.CustomResources {
			filePath := strings.TrimPrefix(cr.FilePath, "/")
			switch cr.Type {
			case runtimewasm.ResourceTypeJDK:
				var data jdkReleaseResourceData
				if err := json.Unmarshal(cr.Data, &data); err != nil || data.Version == "" {
					continue
				}
				key := filePath + "@" + data.Version
				if data.ImplementorVersion != "" {
					key += "@" + data.ImplementorVersion
				}
				if seenJDKTargetVer[key] {
					continue
				}
				seenJDKTargetVer[key] = true

				installedVer := data.Version
				var advisories []jdkAdvisory
				var correttoVer correttoVersion
				useCorretto := false
				if cv, ok := parseCorrettoRelease(data); ok {
					if cAdvs := m.index.jdkCorretto[strconv.Itoa(cv.Major)]; len(cAdvs) > 0 {
						useCorretto = true
						correttoVer = cv
						installedVer = cv.String()
						advisories = cAdvs
					}
				}
				if !useCorretto {
					advisories = m.index.jdkAdvisoriesForVersion(data.Version)
				}

				if nativeJDK.shouldYield(filePath, data.Version, m.index.hasUpstreamJDKAdvisories()) ||
					nativeJDK.shouldYield(filePath, installedVer, m.index.hasUpstreamJDKAdvisories()) {
					m.recordDetection(RuntimeDetection{
						Runtime:        "jdk",
						Image:          image,
						FilePath:       filePath,
						Version:        installedVer,
						Detail:         data.Implementor,
						YieldedToTrivy: true,
					})
					continue
				}

				major := jdkMajorVersion(data.Version)
				addedForRuntime := 0
				dedupedForRuntime := 0
				for _, adv := range advisories {
					var vulnerable bool
					if useCorretto {
						vulnerable = isCorrettoVulnerable(correttoVer, adv)
					} else {
						vulnerable = isJDKVulnerable(data.Version, adv)
					}
					if !vulnerable {
						continue
					}
					if !jdkModulesMatch(data.Modules, requiredJDKModules(m.index.vulns[adv.VulnerabilityID].Description)) {
						continue
					}
					if osJDKCVEs[major][adv.VulnerabilityID] || nativeJDK.cves[adv.VulnerabilityID] {
						dedupedForRuntime++
						continue
					}
					out = append(out, m.buildJDKFinding(image, filePath, installedVer, adv))
					addedForRuntime++
				}

				m.recordDetection(RuntimeDetection{
					Runtime:  "jdk",
					Image:    image,
					FilePath: filePath,
					Version:  installedVer,
					Detail:   data.Implementor,
					Findings: addedForRuntime,
					Deduped:  dedupedForRuntime,
				})

			case runtimewasm.ResourceTypeNode:
				var data nodeRuntimeResourceData
				if err := json.Unmarshal(cr.Data, &data); err != nil || data.Version == "" {
					continue
				}
				nodeCandidates = append(nodeCandidates, candidateNode{
					filePath: filePath,
					version:  data.Version,
					source:   data.Source,
				})
			}
		}
	}

	sort.SliceStable(nodeCandidates, func(i, j int) bool {
		if nodeCandidates[i].version != nodeCandidates[j].version {
			return nodeCandidates[i].version < nodeCandidates[j].version
		}
		if nodeCandidates[i].source != nodeCandidates[j].source {
			return nodeCandidates[i].source == "header"
		}
		return nodeCandidates[i].filePath < nodeCandidates[j].filePath
	})
	seenNodeVersion := make(map[string]bool)
	for _, cand := range nodeCandidates {
		if seenNodeVersion[cand.version] {
			continue
		}
		seenNodeVersion[cand.version] = true

		if nativeNode.shouldYield(cand.filePath, cand.version, m.index.hasUpstreamNodeAdvisories()) {
			m.recordDetection(RuntimeDetection{
				Runtime:        "node",
				Image:          image,
				FilePath:       cand.filePath,
				Version:        cand.version,
				Detail:         cand.source,
				YieldedToTrivy: true,
			})
			continue
		}

		addedForRuntime := 0
		dedupedForRuntime := 0
		seenNodeCVE := make(map[string]bool)
		imageOS := report.Metadata.ImageConfig.OS
		for _, adv := range m.index.nodeAdvisories {
			if !nodeEnvMatchesOS(adv.AffectedEnvironments, imageOS) {
				continue
			}
			if !isNodeVulnerable(cand.version, adv) {
				continue
			}
			if seenNodeCVE[adv.VulnerabilityID] {
				continue
			}
			seenNodeCVE[adv.VulnerabilityID] = true
			if osNodeCVEs[adv.VulnerabilityID] || nativeNode.cves[adv.VulnerabilityID] {
				dedupedForRuntime++
				continue
			}
			out = append(out, m.buildNodeFinding(image, cand.filePath, cand.version, adv))
			addedForRuntime++
		}

		m.recordDetection(RuntimeDetection{
			Runtime:  "node",
			Image:    image,
			FilePath: cand.filePath,
			Version:  cand.version,
			Detail:   cand.source,
			Findings: addedForRuntime,
			Deduped:  dedupedForRuntime,
		})
	}

	return out
}

func (m *RuntimeMatcher) recordDetection(d RuntimeDetection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detections = append(m.detections, d)
	m.added += d.Findings
	m.deduped += d.Deduped
	if d.YieldedToTrivy {
		m.yielded++
	}
}

func (m *RuntimeMatcher) buildJDKFinding(image, filePath, version string, adv jdkAdvisory) model.Finding {
	return m.buildRuntimeFinding(runtimeFindingParams{
		image:        image,
		filePath:     filePath,
		targetType:   "jdk",
		pkgName:      "openjdk",
		version:      version,
		fixedVersion: adv.FixedVersion,
		cveID:        adv.VulnerabilityID,
		vendorIDs:    adv.VendorIDs,
		advSeverity:  adv.Severity,
		advStatus:    adv.Status,
		dataSource:   adv.DataSource,
	})
}

func (m *RuntimeMatcher) buildNodeFinding(image, filePath, version string, adv nodeAdvisory) model.Finding {
	return m.buildRuntimeFinding(runtimeFindingParams{
		image:        image,
		filePath:     filePath,
		targetType:   "node",
		pkgName:      "node",
		version:      version,
		fixedVersion: resolveNodeFixedVersion(version, adv.PatchedVersions),
		cveID:        adv.VulnerabilityID,
		vendorIDs:    adv.VendorIDs,
		advSeverity:  adv.Severity,
		advStatus:    adv.Status,
		dataSource:   adv.DataSource,
	})
}

type runtimeFindingParams struct {
	image        string
	filePath     string
	targetType   string
	pkgName      string
	version      string
	fixedVersion string
	cveID        string
	vendorIDs    []string
	advSeverity  int
	advStatus    int
	dataSource   *trivyDataSource
}

func (m *RuntimeMatcher) buildRuntimeFinding(p runtimeFindingParams) model.Finding {
	vuln := m.index.vulns[p.cveID]

	dataSourceID := ""
	if p.dataSource != nil {
		dataSourceID = p.dataSource.ID
	}
	severity, severitySource := pickRuntimeSeverity(p.cveID, vuln, p.advSeverity, dataSourceID)

	status := "affected"
	if p.fixedVersion != "" {
		status = "fixed"
	} else {
		switch p.advStatus {
		case 5:
			status = "will_not_fix"
		case 6:
			status = "fix_deferred"
		case 7:
			status = "end_of_life"
		}
	}

	cvssMap := convertDBCVSS(vuln.CVSS)
	purl := fmt.Sprintf("pkg:generic/%s@%s", p.pkgName, url.QueryEscape(p.version))
	uidSum := sha256.Sum256([]byte(p.targetType + ":" + p.filePath + ":" + p.version))
	uid := hex.EncodeToString(uidSum[:8])

	primaryURL := ""
	if strings.HasPrefix(p.cveID, "CVE-") {
		primaryURL = "https://avd.aquasec.com/nvd/" + strings.ToLower(p.cveID)
	}

	return model.Finding{
		ID:               p.cveID,
		ImageRef:         p.image,
		Target:           p.filePath,
		TargetClass:      "lang-pkgs",
		TargetType:       p.targetType,
		PackageID:        p.pkgName + "@" + p.version,
		PackageName:      p.pkgName,
		PackagePURL:      purl,
		PackageUID:       uid,
		PackagePath:      p.filePath,
		InstalledVersion: p.version,
		FixedVersion:     p.fixedVersion,
		Severity:         severity,
		SeveritySource:   severitySource,
		VendorSeverity:   vendorSeverityFromTrivy(vuln.VendorSeverity),
		Status:           status,
		Title:            vuln.Title,
		Description:      vuln.Description,
		DataSource:       dataSourceFromTrivy(p.dataSource),
		PrimaryURL:       primaryURL,
		VendorIDs:        append([]string(nil), p.vendorIDs...),
		References:       append([]string(nil), vuln.References...),
		PublishedDate:    vuln.PublishedDate,
		LastModifiedDate: vuln.LastModifiedDate,
		CVSSVector:       bestCVSSVector(cvssMap),
		CVSS:             copyCVSSFromTrivy(cvssMap),
	}
}

func pickRuntimeSeverity(vulnID string, vuln dbVulnerability, advSeverity int, dataSourceID string) (string, string) {
	candidates := []string{dataSourceID, "nvd"}
	if strings.HasPrefix(vulnID, "GHSA-") {
		candidates = []string{dataSourceID, "ghsa", "nvd"}
	}
	for _, src := range candidates {
		if src == "" {
			continue
		}
		if sev, ok := vuln.VendorSeverity[src]; ok && sev > 0 {
			return trivySeverityName(sev), src
		}
	}
	if vuln.Severity != "" && vuln.Severity != "UNKNOWN" {
		return vuln.Severity, ""
	}
	if advSeverity > 0 {
		return trivySeverityName(advSeverity), dataSourceID
	}
	if len(vuln.VendorSeverity) > 0 {
		keys := make([]string, 0, len(vuln.VendorSeverity))
		for k := range vuln.VendorSeverity {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sev := vuln.VendorSeverity[k]; sev > 0 {
				return trivySeverityName(sev), k
			}
		}
	}
	return "UNKNOWN", ""
}

func convertDBCVSS(values map[string]dbCVSSValue) map[string]trivyCVSS {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]trivyCVSS, len(values))
	for src, v := range values {
		info := trivyCVSS{
			V2Vector:  v.V2Vector,
			V3Vector:  v.V3Vector,
			V40Vector: v.V40Vector,
		}
		if v.V2Score > 0 {
			s := v.V2Score
			info.V2Score = &s
		}
		if v.V3Score > 0 {
			s := v.V3Score
			info.V3Score = &s
		}
		if v.V40Score > 0 {
			s := v.V40Score
			info.V40Score = &s
		}
		out[src] = info
	}
	return out
}

// osOpenJDKMajor extracts the OpenJDK major version from OS package names like
// openjdk-17-jre-headless, openjdk17-jre, java-17-openjdk-headless, or java-1.8.0-openjdk.
func osOpenJDKMajor(pkgName string) string {
	name := strings.ToLower(strings.TrimSpace(pkgName))
	for _, prefix := range []string{"openjdk-", "openjdk", "java-"} {
		if after, ok := strings.CutPrefix(name, prefix); ok {
			if prefix == "java-" {
				if !strings.Contains(after, "openjdk") {
					continue
				}
				if legacy, ok := strings.CutPrefix(after, "1."); ok {
					after = legacy
				}
			}
			var i int
			for i < len(after) && after[i] >= '0' && after[i] <= '9' {
				i++
			}
			if i > 0 {
				return after[:i]
			}
		}
	}
	return ""
}
