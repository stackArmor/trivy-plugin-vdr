package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	npmversion "github.com/aquasecurity/go-npm-version/pkg"
)

const (
	defaultNodeSecurityWGURL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
	nodeSecurityWGCacheTTL   = 24 * time.Hour
	nodeSecurityWGFetchLimit = 16 << 20 // 16 MiB
)

var nodeSecurityWGDataSource = trivyDataSource{
	ID:   "nodejs",
	Name: "Node.js Ecosystem Security Working Group",
	URL:  "https://github.com/nodejs/security-wg",
}

type nodeRuntimeResourceData struct {
	Version string `json:"version"`
	Source  string `json:"source"` // "header" or "binary"
}

// nodeAdvisory represents a normalized Node.js core runtime advisory.
type nodeAdvisory struct {
	VulnerabilityID      string
	VendorIDs            []string
	Severity             int
	Status               int
	VulnerableVersions   []string
	PatchedVersions      []string
	UnaffectedVersions   []string
	AffectedEnvironments []string
	DataSource           *trivyDataSource
}

// rawNodeCoreAdvisory mirrors the schema in nodejs/security-wg vuln/core/index.json
// (matching aquasecurity/trivy-db PR #683).
type rawNodeCoreAdvisory struct {
	CVE                  []string        `json:"cve"`
	Vulnerable           string          `json:"vulnerable"`
	Patched              string          `json:"patched"`
	Ref                  string          `json:"ref"`
	Description          string          `json:"description"`
	Overview             string          `json:"overview"`
	Severity             string          `json:"severity"`
	CVSSVector           string          `json:"cvss"`
	CVSSScore            json.RawMessage `json:"cvss_score"`
	AffectedEnvironments []string        `json:"affectedEnvironments"`
}

func loadNodeSecurityWGAdvisories(ctx context.Context, cacheDir, feedURL string, forceRefresh bool) ([]nodeAdvisory, map[string]dbVulnerability, error) {
	if feedURL == "" {
		feedURL = defaultNodeSecurityWGURL
	}
	var cachePath string
	if cacheDir != "" {
		cachePath = filepath.Join(cacheDir, "node-security-wg", "index.json")
	}

	var cachedBytes []byte
	if cachePath != "" {
		if info, err := os.Stat(cachePath); err == nil && !info.IsDir() {
			if data, readErr := os.ReadFile(cachePath); readErr == nil && len(data) > 0 {
				cachedBytes = data
				if !forceRefresh && time.Since(info.ModTime()) < nodeSecurityWGCacheTTL {
					return parseNodeSecurityWGJSON(cachedBytes)
				}
			}
		}
	}

	fetched, err := fetchNodeSecurityWGJSON(ctx, feedURL)
	if err != nil {
		if len(cachedBytes) > 0 {
			return parseNodeSecurityWGJSON(cachedBytes)
		}
		return nil, nil, err
	}

	advisories, vulns, parseErr := parseNodeSecurityWGJSON(fetched)
	if parseErr != nil {
		if len(cachedBytes) > 0 {
			return parseNodeSecurityWGJSON(cachedBytes)
		}
		return nil, nil, parseErr
	}

	if cachePath != "" {
		_ = writeAtomicCacheFile(cachePath, fetched)
	}
	return advisories, vulns, nil
}

func fetchNodeSecurityWGJSON(ctx context.Context, feedURL string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build node security-wg request: %w", err)
	}
	req.Header.Set("User-Agent", "trivy-plugin-vdr")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch node security-wg core index: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch node security-wg core index: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, nodeSecurityWGFetchLimit))
	if err != nil {
		return nil, fmt.Errorf("read node security-wg core index: %w", err)
	}
	return data, nil
}

func writeAtomicCacheFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

func parseNodeSecurityWGJSON(raw []byte) ([]nodeAdvisory, map[string]dbVulnerability, error) {
	var index map[string]rawNodeCoreAdvisory
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, nil, fmt.Errorf("parse node security-wg core index: %w", err)
	}

	keys := make([]string, 0, len(index))
	for k := range index {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	ds := nodeSecurityWGDataSource
	advisories := make([]nodeAdvisory, 0, len(index))
	vulns := make(map[string]dbVulnerability, len(index))
	seen := make(map[string]bool)

	for _, key := range keys {
		entry := index[key]
		if len(entry.CVE) == 0 {
			continue
		}
		vulnerable := splitNodeRanges(entry.Vulnerable)
		patched := splitNodeRanges(entry.Patched)
		sevInt := parseSeverityStringToTrivyInt(entry.Severity)
		score := parseRawScore(entry.CVSSScore)

		for _, cveID := range entry.CVE {
			cveID = strings.TrimSpace(cveID)
			if cveID == "" {
				continue
			}
			// Deduplicate identical (CVE, vulnerable, patched) pairs while keeping distinct entries.
			dedupeKey := cveID + "|" + strings.Join(vulnerable, "||") + "|" + strings.Join(patched, "||")
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true

			advisories = append(advisories, nodeAdvisory{
				VulnerabilityID:      cveID,
				Severity:             sevInt,
				VulnerableVersions:   vulnerable,
				PatchedVersions:      patched,
				AffectedEnvironments: append([]string(nil), entry.AffectedEnvironments...),
				DataSource:           &ds,
			})

			v := dbVulnerability{
				Title:       strings.TrimSpace(entry.Description),
				Description: strings.TrimSpace(entry.Overview),
				Severity:    strings.ToUpper(strings.TrimSpace(entry.Severity)),
			}
			if sevInt > 0 {
				v.VendorSeverity = map[string]int{ds.ID: sevInt}
			}
			if entry.Ref != "" {
				v.References = []string{strings.TrimSpace(entry.Ref)}
			}
			if entry.CVSSVector != "" || score > 0 {
				cv := dbCVSSValue{}
				if strings.HasPrefix(entry.CVSSVector, "CVSS:4.0/") {
					cv.V40Vector = entry.CVSSVector
					cv.V40Score = score
				} else if entry.CVSSVector != "" {
					cv.V3Vector = entry.CVSSVector
					cv.V3Score = score
				} else if score > 0 {
					cv.V3Score = score
				}
				v.CVSS = map[string]dbCVSSValue{ds.ID: cv}
			}
			vulns[cveID] = v
		}
	}

	sort.Slice(advisories, func(i, j int) bool {
		if advisories[i].VulnerabilityID != advisories[j].VulnerabilityID {
			return advisories[i].VulnerabilityID < advisories[j].VulnerabilityID
		}
		return strings.Join(advisories[i].VulnerableVersions, "||") < strings.Join(advisories[j].VulnerableVersions, "||")
	})

	return advisories, vulns, nil
}

func splitNodeRanges(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, "||") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseSeverityStringToTrivyInt(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "LOW":
		return 1
	case "MEDIUM", "MODERATE":
		return 2
	case "HIGH":
		return 3
	case "CRITICAL":
		return 4
	default:
		return 0
	}
}

func parseRawScore(raw json.RawMessage) float64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	s = strings.Trim(s, `"`)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return f
}

// matchNodeVersion checks whether a Node.js runtime version satisfies an npm semver constraint
// (matching aquasecurity/trivy PR #10951).
func matchNodeVersion(currentVersion, constraint string) (bool, error) {
	v, err := npmversion.NewVersion(currentVersion)
	if err != nil {
		return false, fmt.Errorf("Node.js version error (%s): %w", currentVersion, err)
	}
	c, err := npmversion.NewConstraints(constraint, npmversion.WithPreRelease(true))
	if err != nil {
		return false, fmt.Errorf("Node.js constraint error (%s): %w", constraint, err)
	}
	return c.Check(v), nil
}

func isNodeVulnerable(pkgVer string, adv nodeAdvisory) bool {
	if slices.Contains(adv.VulnerableVersions, "") || slices.Contains(adv.PatchedVersions, "") {
		return true
	}
	var matched bool
	var err error
	if len(adv.VulnerableVersions) > 0 {
		matched, err = matchNodeVersion(pkgVer, strings.Join(adv.VulnerableVersions, " || "))
		if err != nil || !matched {
			return false
		}
	}
	secure := slices.Concat(adv.PatchedVersions, adv.UnaffectedVersions)
	if len(secure) == 0 {
		return matched
	}
	isSecure, err := matchNodeVersion(pkgVer, strings.Join(secure, " || "))
	if err != nil {
		return false
	}
	return !isSecure
}

// resolveNodeFixedVersion extracts the cleanest patched version for an installed
// Node.js runtime line (e.g., for 22.14.0 and ["^22.23.4", "^24.22.1"], returns "22.23.4").
func resolveNodeFixedVersion(installedVer string, patched []string) string {
	if len(patched) == 0 {
		return ""
	}
	installedMajor := nodeMajorVersion(installedVer)
	var sameMajor []string
	var allClean []string
	for _, p := range patched {
		cleaned := cleanNodePatchedConstraint(p)
		if cleaned == "" {
			continue
		}
		allClean = append(allClean, cleaned)
		if installedMajor != "" && nodeMajorVersion(cleaned) == installedMajor {
			sameMajor = append(sameMajor, cleaned)
		}
	}
	if len(sameMajor) > 0 {
		return strings.Join(sameMajor, ", ")
	}
	return strings.Join(allClean, ", ")
}

func cleanNodePatchedConstraint(s string) string {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{">=", "==", "^", "~", "="} {
		if after, ok := strings.CutPrefix(s, prefix); ok {
			s = strings.TrimSpace(after)
			break
		}
	}
	return s
}

func nodeMajorVersion(ver string) string {
	major, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(ver), "v"), ".")
	major, _, _ = strings.Cut(major, "-")
	major, _, _ = strings.Cut(major, "+")
	return major
}

// mergeNodeVulnMetadata combines Trivy DB's NVD/vendor metadata with nodejs/security-wg
// fallback metadata, preserving rich CVSS/dates from trivy.db while filling any gaps.
func mergeNodeVulnMetadata(dbVuln, feedVuln dbVulnerability) dbVulnerability {
	out := dbVuln
	if out.Title == "" {
		out.Title = feedVuln.Title
	}
	if out.Description == "" {
		out.Description = feedVuln.Description
	}
	if out.Severity == "" || out.Severity == "UNKNOWN" {
		out.Severity = feedVuln.Severity
	}
	if len(feedVuln.VendorSeverity) > 0 {
		merged := make(map[string]int, len(out.VendorSeverity)+len(feedVuln.VendorSeverity))
		for k, v := range feedVuln.VendorSeverity {
			merged[k] = v
		}
		for k, v := range out.VendorSeverity {
			merged[k] = v
		}
		out.VendorSeverity = merged
	}
	if len(feedVuln.CVSS) > 0 {
		merged := make(map[string]dbCVSSValue, len(out.CVSS)+len(feedVuln.CVSS))
		for k, v := range feedVuln.CVSS {
			merged[k] = v
		}
		for k, v := range out.CVSS {
			merged[k] = v
		}
		out.CVSS = merged
	}
	if len(feedVuln.References) > 0 {
		seen := make(map[string]bool, len(out.References))
		for _, r := range out.References {
			seen[r] = true
		}
		for _, r := range feedVuln.References {
			if !seen[r] {
				seen[r] = true
				out.References = append(out.References, r)
			}
		}
	}
	return out
}

// nodeEnvMatchesOS checks whether a nodejs/security-wg affectedEnvironments list
// applies to the container image's target OS (e.g., skipping "win32"-only CVEs on
// "linux" containers). Empty/unknown OS or empty environments match conservatively.
func nodeEnvMatchesOS(envs []string, imageOS string) bool {
	if len(envs) == 0 {
		return true
	}
	osName := strings.ToLower(strings.TrimSpace(imageOS))
	if osName == "" {
		return true
	}
	mapped := osName
	if mapped == "windows" {
		mapped = "win32"
	}
	for _, env := range envs {
		e := strings.ToLower(strings.TrimSpace(env))
		if e == "" || e == "all" || e == mapped || e == osName {
			return true
		}
	}
	return false
}

// osNodePackageMatches reports whether an OS package name corresponds to a
// distro-packaged Node.js runtime (e.g., nodejs, nodejs-current, nodejs22, libnode115).
func osNodePackageMatches(pkgName string) bool {
	name := strings.ToLower(strings.TrimSpace(pkgName))
	if name == "nodejs" || name == "node" {
		return true
	}
	if strings.HasPrefix(name, "nodejs-") || strings.HasPrefix(name, "nodejs-current") || strings.HasPrefix(name, "libnode") {
		return true
	}
	if after, ok := strings.CutPrefix(name, "nodejs"); ok && len(after) > 0 && after[0] >= '0' && after[0] <= '9' {
		return true
	}
	return false
}
