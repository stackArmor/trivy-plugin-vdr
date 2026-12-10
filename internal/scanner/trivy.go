package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/distribution/reference"
	"github.com/stackArmor/trivy-plugin-vdr/internal/log"
	"github.com/stackArmor/trivy-plugin-vdr/internal/model"
	"github.com/stackArmor/trivy-plugin-vdr/internal/registry"
)

const defaultTrivyBinary = "trivy"
const defaultParallelScans = 5

var defaultImageScanRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second}

type Runner interface {
	ScanImage(ctx context.Context, image string, timeout time.Duration) ([]model.Finding, error)
}

type OptionRunner interface {
	ScanImageWithOptions(ctx context.Context, image string, timeout time.Duration, options ScanImageOptions) ([]model.Finding, error)
}

type ScanImageOptions struct {
	SkipDirs []string
	Platform string
}

type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
}

type TrivyRunner struct {
	Binary          string
	ImageSrc        string
	GoBinaryFilter  *GoBinaryFilter
	ModuleDir       string
	RuntimeMatcher  *RuntimeMatcher
	CacheDir        string
	DockerConfigDir string
	// RegistryAuths provides normalized host-scoped credentials. Each image scan
	// receives only the credentials matching that image's registry.
	RegistryAuths map[string]registry.DockerAuth
	// OCIVEXIncluded enables OCI CycloneDX VEX attestation lookup for every
	// scanned image.
	OCIVEXIncluded bool
	// VEXOCIRegistries enables OCI CycloneDX VEX attestation lookup for images
	// whose registry/repository matches one of these allowlist entries. Host-only
	// entries match the registry host; host/path entries match that repository
	// prefix.
	VEXOCIRegistries []string
	// OCIVEXFetcher reads an opted-in image's VEX attestations. Nil uses the
	// registry client with RegistryAuths.
	OCIVEXFetcher OCIVEXFetcher
	// SkipDBUpdate passes --skip-db-update to each scan. Set this only after the
	// vulnerability DB has been downloaded once via EnsureVulnDB so scans reuse
	// it instead of each re-checking for an update.
	SkipDBUpdate  bool
	CommandRunner CommandRunner
	// Logger receives self-heal notices. Optional.
	Logger *log.Logger
	// healOnce, when non-nil, enables one-shot cache self-healing: if a scan
	// fails with a corrupted/locked Trivy cache, the cache is cleared and the DB
	// re-downloaded once, then the scan is retried. Shared across all scans.
	healOnce *sync.Once
	// workerCaches, when non-nil, hands out an isolated cache directory per scan
	// so concurrent scans don't contend on a shared scan-cache lock.
	workerCaches *workerCachePool
	// moduleDisabled, when non-nil and set to true, disables --module-dir for
	// the remainder of the run after a WASM module load/flag compatibility error.
	moduleDisabled *atomic.Bool
}

// WithSelfHeal returns a copy of the runner with one-shot cache self-healing
// enabled, sharing heal state so the cache is repaired at most once per run.
func (r TrivyRunner) WithSelfHeal() TrivyRunner {
	r.healOnce = &sync.Once{}
	return r
}

// WithRuntimeFailSafe returns a copy of the runner with shared WASM module
// fail-safe state: if Trivy rejects --module-dir or fails to load the WASM
// module, subsequent scans automatically fall back without --module-dir.
func (r TrivyRunner) WithRuntimeFailSafe() TrivyRunner {
	r.moduleDisabled = &atomic.Bool{}
	return r
}

// SupportsModuleDir probes `trivy image --help` to verify that the installed
// Trivy binary supports the --module-dir flag before enabling WASM modules.
func (r TrivyRunner) SupportsModuleDir(ctx context.Context) bool {
	stdout, stderr, err := r.commandRunner().Run(ctx, r.binary(), "image", "--help")
	if err != nil {
		return false
	}
	return bytes.Contains(stdout, []byte("--module-dir")) || bytes.Contains(stderr, []byte("--module-dir"))
}

func (r TrivyRunner) binary() string {
	if r.Binary == "" {
		return defaultTrivyBinary
	}
	return r.Binary
}

func (r TrivyRunner) commandRunner() CommandRunner {
	if r.CommandRunner != nil {
		return r.CommandRunner
	}
	return execCommandRunner{extraEnv: r.dockerEnv()}
}

// Version returns the version reported by the same Trivy binary used for image
// scans.
func (r TrivyRunner) Version(ctx context.Context) (string, error) {
	version, _, err := r.VersionMetadata(ctx)
	return version, err
}

// VersionMetadata returns Trivy's version and the database/check-bundle
// metadata from the same cache used for scans.
func (r TrivyRunner) VersionMetadata(ctx context.Context) (string, model.ScannerMetadata, error) {
	args := []string{"version", "--format", "json"}
	if r.CacheDir != "" {
		args = append(args, "--cache-dir", r.CacheDir)
	}
	stdout, stderr, err := r.commandRunner().Run(ctx, r.binary(), args...)
	if err != nil {
		return "", model.ScannerMetadata{}, fmt.Errorf("trivy version failed: %w: %s", err, string(bytes.TrimSpace(stderr)))
	}
	var result struct {
		Version         string `json:"Version"`
		VulnerabilityDB *struct {
			Version      int    `json:"Version"`
			UpdatedAt    string `json:"UpdatedAt"`
			NextUpdate   string `json:"NextUpdate"`
			DownloadedAt string `json:"DownloadedAt"`
		} `json:"VulnerabilityDB"`
		JavaDB *struct {
			Version      int    `json:"Version"`
			UpdatedAt    string `json:"UpdatedAt"`
			NextUpdate   string `json:"NextUpdate"`
			DownloadedAt string `json:"DownloadedAt"`
		} `json:"JavaDB"`
		CheckBundle *struct {
			Digest       string `json:"Digest"`
			DownloadedAt string `json:"DownloadedAt"`
		} `json:"CheckBundle"`
	}
	if err := json.Unmarshal(stdout, &result); err != nil {
		return "", model.ScannerMetadata{}, fmt.Errorf("parse trivy version: %w", err)
	}
	result.Version = strings.TrimSpace(result.Version)
	if result.Version == "" {
		return "", model.ScannerMetadata{}, errors.New("parse trivy version: response did not contain Version")
	}
	metadata := model.ScannerMetadata{}
	if db := result.VulnerabilityDB; db != nil {
		metadata.VulnerabilityDB = &model.ScannerDatabaseMetadata{Version: db.Version, UpdatedAt: db.UpdatedAt, NextUpdate: db.NextUpdate, DownloadedAt: db.DownloadedAt}
	}
	if db := result.JavaDB; db != nil {
		metadata.JavaDB = &model.ScannerDatabaseMetadata{Version: db.Version, UpdatedAt: db.UpdatedAt, NextUpdate: db.NextUpdate, DownloadedAt: db.DownloadedAt}
	}
	if bundle := result.CheckBundle; bundle != nil {
		metadata.CheckBundle = &model.ScannerBundleMetadata{Digest: bundle.Digest, DownloadedAt: bundle.DownloadedAt}
	}
	return result.Version, metadata, nil
}

// EnsureDatabases downloads/updates the Trivy vulnerability database and the
// Java index database once up front so per-image scans can run with
// --skip-db-update --skip-java-db-update and share the cache safely. Downloading
// these mid-scan (the Java DB is ~900MB) is what corrupts a shared cache when
// scans run concurrently, so doing it once before scanning makes parallel scans
// against a single cache directory safe.
func (r TrivyRunner) EnsureDatabases(ctx context.Context) error {
	if err := r.downloadDB(ctx, "--download-db-only"); err != nil {
		return fmt.Errorf("vulnerability DB: %w", err)
	}
	if err := r.downloadDB(ctx, "--download-java-db-only"); err != nil {
		return fmt.Errorf("Java DB: %w", err)
	}
	return nil
}

func (r TrivyRunner) downloadDB(ctx context.Context, downloadFlag string) error {
	args := []string{"image", downloadFlag, "--skip-version-check"}
	if r.CacheDir != "" {
		args = append(args, "--cache-dir", r.CacheDir)
	}
	_, stderr, err := r.commandRunner().Run(ctx, r.binary(), args...)
	if err != nil {
		return fmt.Errorf("trivy %s failed: %w: %s", downloadFlag, err, string(bytes.TrimSpace(stderr)))
	}
	return nil
}

func (r TrivyRunner) ScanImage(ctx context.Context, image string, timeout time.Duration) ([]model.Finding, error) {
	return r.ScanImageWithOptions(ctx, image, timeout, ScanImageOptions{})
}

func (r TrivyRunner) ScanImageWithOptions(ctx context.Context, image string, timeout time.Duration, options ScanImageOptions) ([]model.Finding, error) {
	// With isolated worker caches, acquire one for the duration of this scan so
	// each concurrent scan writes to its own fs (fanal) cache.
	cacheDir := r.CacheDir
	if r.workerCaches != nil {
		d := <-r.workerCaches.free
		defer func() { r.workerCaches.free <- d }()
		cacheDir = d
	}

	findings, err := r.scanOnce(ctx, cacheDir, image, timeout, options)
	if err != nil && r.healOnce != nil && looksLikeCacheCorruption(err) {
		findings, err = r.healAndRescan(ctx, cacheDir, image, timeout, options)
	}
	if err == nil && r.useOCIVEX(image) {
		r.applyOCIVEX(ctx, image, timeout, findings)
	}
	return findings, err
}

func (r TrivyRunner) healAndRescan(ctx context.Context, cacheDir, image string, timeout time.Duration, options ScanImageOptions) ([]model.Finding, error) {
	// One-shot cache self-heal: a corrupted database fails every scan until
	// cleared. Repair it once (shared across workers) and retry.
	r.healOnce.Do(func() {
		r.Logger.Warn("detected a corrupted Trivy database; clearing and re-downloading")
		if healErr := r.healCache(ctx); healErr != nil {
			r.Logger.Error("cache self-heal failed: %v", healErr)
		} else {
			r.Logger.Info("Trivy database repaired")
		}
	})
	return r.scanOnce(ctx, cacheDir, image, timeout, options)
}

func (r TrivyRunner) scanOnce(ctx context.Context, cacheDir, image string, timeout time.Duration, options ScanImageOptions) ([]model.Finding, error) {
	useModuleDir := r.ModuleDir != "" && (r.moduleDisabled == nil || !r.moduleDisabled.Load())
	stdout, stderr, err := r.runTrivyImage(ctx, cacheDir, image, timeout, options, useModuleDir)
	if err != nil && useModuleDir && looksLikeWASMModuleError(fmt.Errorf("%w: %s", err, string(stderr))) {
		if r.moduleDisabled == nil || r.moduleDisabled.CompareAndSwap(false, true) {
			if r.Logger != nil {
				r.Logger.Warn("runtime WASM module incompatible with installed Trivy (%s); retrying without --module-dir and disabling for remaining scans", string(bytes.TrimSpace(stderr)))
			}
		}
		stdout, stderr, err = r.runTrivyImage(ctx, cacheDir, image, timeout, options, false)
	}
	if err != nil {
		return nil, fmt.Errorf("trivy image scan failed for %q: %w: %s", image, err, string(bytes.TrimSpace(stderr)))
	}

	var report trivyReport
	if err := json.Unmarshal(stdout, &report); err != nil {
		return nil, fmt.Errorf("parse trivy JSON for %q: %w", image, err)
	}
	if r.GoBinaryFilter != nil {
		r.filterGoBinaryFindings(ctx, image, &report)
	}
	findings := report.findings(image)
	if r.RuntimeMatcher != nil {
		findings = append(findings, r.RuntimeMatcher.MatchReport(image, &report)...)
	}
	return findings, nil
}

func (r TrivyRunner) runTrivyImage(ctx context.Context, cacheDir, image string, timeout time.Duration, options ScanImageOptions, useModuleDir bool) ([]byte, []byte, error) {
	imageSrc := r.ImageSrc
	if imageSrc == "" {
		imageSrc = "remote"
	}

	args := []string{"image"}
	if cacheDir != "" {
		args = append(args, "--cache-dir", cacheDir)
	}
	if r.SkipDBUpdate {
		args = append(args, "--skip-db-update", "--skip-java-db-update")
	}
	if useModuleDir && r.ModuleDir != "" {
		args = append(args, "--module-dir", r.ModuleDir)
	}
	args = append(args, "--image-src", imageSrc, "--skip-version-check", "--format", "json", "--scanners", "vuln")
	if options.Platform != "" {
		args = append(args, "--platform", options.Platform)
	}
	seenDirs := make(map[string]bool)
	for _, dir := range options.SkipDirs {
		if dir == "" {
			continue
		}
		if !seenDirs[dir] {
			seenDirs[dir] = true
			args = append(args, "--skip-dirs", dir)
		}
		if trimmed := strings.TrimPrefix(dir, "/"); trimmed != "" && !seenDirs[trimmed] {
			seenDirs[trimmed] = true
			args = append(args, "--skip-dirs", trimmed)
		}
	}
	args = append(args, "--timeout", timeout.String(), image)
	if r.GoBinaryFilter != nil && timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return r.imageCommandRunner(image).Run(ctx, r.binary(), args...)
}

// useOCIVEX reports whether image opted into OCI CycloneDX VEX lookup. VEX is
// read by applyOCIVEX rather than Trivy's --vex oci, so opted-in images are
// scanned with the same Trivy arguments as every other image.
func (r TrivyRunner) useOCIVEX(image string) bool {
	if r.OCIVEXIncluded {
		return true
	}
	if len(r.VEXOCIRegistries) == 0 {
		return false
	}
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return false
	}
	domain := reference.Domain(ref)
	path := reference.Path(ref)
	repository := domain
	if path != "" {
		repository += "/" + path
	}
	for _, allowed := range r.VEXOCIRegistries {
		allowed = strings.TrimSpace(allowed)
		if allowed == "" {
			continue
		}
		if !strings.Contains(allowed, "/") {
			if domain == allowed {
				return true
			}
			continue
		}
		if repository == allowed || strings.HasPrefix(repository, allowed+"/") {
			return true
		}
	}
	return false
}

// workerCachePool hands out isolated Trivy cache directories so concurrent scans
// don't contend on a shared fs (fanal) cache lock. Each directory shares the
// vulnerability and Java databases with the base cache via hardlinks (no extra
// disk) but has its own scan cache.
type workerCachePool struct {
	free chan string
	dirs []string
}

func (p *workerCachePool) remove() {
	for _, dir := range p.dirs {
		os.RemoveAll(dir)
	}
}

// PrepareWorkerCaches builds n isolated cache directories (DBs hardlinked from
// the base cache) and returns a runner that hands them out per scan, plus a
// cleanup func. With n <= 1 or no CacheDir it is a no-op. Call after
// EnsureDatabases so the databases exist to hardlink.
func (r TrivyRunner) PrepareWorkerCaches(n int) (TrivyRunner, func(), error) {
	if n <= 1 || r.CacheDir == "" {
		return r, func() {}, nil
	}
	pool := &workerCachePool{free: make(chan string, n)}
	for i := 0; i < n; i++ {
		dir, err := r.makeWorkerCache()
		if err != nil {
			pool.remove()
			return r, func() {}, err
		}
		pool.dirs = append(pool.dirs, dir)
		pool.free <- dir
	}
	r.workerCaches = pool
	return r, pool.remove, nil
}

func (r TrivyRunner) makeWorkerCache() (string, error) {
	dir, err := os.MkdirTemp(r.CacheDir, "worker-")
	if err != nil {
		return "", err
	}
	for _, sub := range []string{"db", "java-db"} {
		src := filepath.Join(r.CacheDir, sub)
		entries, err := os.ReadDir(src)
		if err != nil {
			if os.IsNotExist(err) {
				continue // Java DB may be absent until a Java image is scanned.
			}
			os.RemoveAll(dir)
			return "", err
		}
		dst := filepath.Join(dir, sub)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if err := os.Link(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
				os.RemoveAll(dir)
				return "", err
			}
		}
	}
	return dir, nil
}

// healCache removes the Trivy database subdirectories and re-downloads them,
// leaving the scan cache (fanal) and enrichment caches (epss, vulnrichment)
// untouched so concurrent scans are not disrupted.
func (r TrivyRunner) healCache(ctx context.Context) error {
	if r.CacheDir == "" {
		return nil
	}
	for _, sub := range []string{"db", "java-db"} {
		if err := os.RemoveAll(filepath.Join(r.CacheDir, sub)); err != nil {
			return err
		}
	}
	return r.EnsureDatabases(ctx)
}

// looksLikeCacheCorruption reports whether an error indicates a genuinely
// corrupted database that a re-download could fix. It deliberately excludes
// transient cache-lock contention ("cache may be in use", "unable to initialize
// fs cache"), which is not corruption and must not trigger a destructive
// clear+redownload that would disrupt other in-flight scans.
func looksLikeCacheCorruption(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, sig := range []string{
		"unexpected fault",
		"sigsegv",
		"segmentation violation",
		"bbolt",
		"invalid database",
		"panic:",
	} {
		if strings.Contains(msg, sig) {
			return true
		}
	}
	return false
}

type CacheCleaner interface {
	Cleanup(ctx context.Context) error
}

type CleanupPolicy string

const (
	CleanupAuto   CleanupPolicy = "auto"
	CleanupAlways CleanupPolicy = "always"
	CleanupNever  CleanupPolicy = "never"
)

type Warning struct {
	// Skipped marks an unavailable image used only by completed Jobs; it is not a scan failure.
	Skipped  bool
	ImageRef string
	Platform string
	Message  string
}

type ScanOptions struct {
	Timeout             time.Duration
	ParallelScans       int
	CacheCleanup        CleanupPolicy
	CacheDir            string
	CacheMinFreeGB      int
	CacheMinFreePercent int
	CacheCleaner        CacheCleaner
	Logger              *log.Logger
	RetryDelays         []time.Duration
}

func ScanInventory(ctx context.Context, inventory *model.Inventory, runner Runner, timeout time.Duration) ([]model.Finding, error) {
	if inventory == nil {
		return nil, nil
	}

	images := orderedInventoryImages(inventory)
	var findings []model.Finding
	for _, image := range images {
		scanned, err := scanInventoryImage(ctx, runner, image, timeout)
		if err != nil {
			return nil, err
		}
		for _, finding := range scanned {
			finding.ImageRef = image.ImageRef
			if image.NormalizedImage != "" {
				finding.NormalizedImage = image.NormalizedImage
			}
			finding.AffectedResources = append([]model.ResourceRef(nil), image.Resources...)
			findings = append(findings, finding)
		}
	}
	return findings, nil
}

func ScanInventoryWithOptions(ctx context.Context, inventory *model.Inventory, runner Runner, options ScanOptions) ([]model.Finding, []Warning, error) {
	if inventory == nil {
		return nil, nil, nil
	}
	if options.CacheCleanup == "" {
		options.CacheCleanup = CleanupAuto
	}
	if options.CacheCleanup != CleanupNever && options.CacheCleaner == nil {
		options.CacheCleaner = NewCacheCleaner(CacheCleanupOptions{
			Policy:         options.CacheCleanup,
			CacheDir:       options.CacheDir,
			MinFreeGB:      options.CacheMinFreeGB,
			MinFreePercent: options.CacheMinFreePercent,
		})
	}
	images := orderedInventoryImages(inventory)
	sort.SliceStable(images, func(i, j int) bool {
		if images[i].ImageRef != images[j].ImageRef {
			return images[i].ImageRef < images[j].ImageRef
		}
		return images[i].Platform < images[j].Platform
	})

	parallelScans := options.ParallelScans
	if parallelScans <= 0 {
		parallelScans = defaultParallelScans
	}
	retryDelays := options.RetryDelays
	if retryDelays == nil {
		retryDelays = defaultImageScanRetryDelays
	}

	jobs := make(chan int)
	results := make([]scanResult, len(images))
	parentCtx := ctx
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	total := len(images)
	completedJobs := completedJobResources(inventory)
	var done atomic.Int64

	scanIndex := func(index int) {
		image := images[index]
		label := imageScanLabel(image.ImageRef, image.Platform)
		options.Logger.Info("scanning %s", label)
		findings, err := scanInventoryImageWithRetry(ctx, runner, image, options.Timeout, retryDelays, options.Logger)
		result := scanResult{findings: findings, err: err, completed: err == nil}
		result.skipped = missingCompletedJobImage(err, image, completedJobs)
		if err == nil {
			for i := range result.findings {
				result.findings[i].ImageRef = image.ImageRef
				if image.NormalizedImage != "" {
					result.findings[i].NormalizedImage = image.NormalizedImage
				}
				result.findings[i].AffectedResources = append([]model.ResourceRef(nil), image.Resources...)
			}
		}
		results[index] = result
		// A single image failure is recorded and surfaced as a warning; it does
		// not cancel sibling scans or abort the run.
		n := done.Add(1)
		if result.skipped {
			options.Logger.Warn("[%d/%d] %s: %s", n, total, label, skippedCompletedJobMessage)
		} else if err != nil {
			options.Logger.Warn("[%d/%d] %s failed: %v", n, total, label, err)
		} else {
			options.Logger.Info("[%d/%d] %s: %d findings", n, total, label, len(findings))
		}
	}

	var wg sync.WaitGroup
	for worker := 0; worker < parallelScans; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				scanIndex(index)
			}
		}()
	}
	for index := 0; index < total; index++ {
		select {
		case <-ctx.Done():
		case jobs <- index:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()

	// The derived ctx is only cancelled when the parent is, so any cancellation
	// here means the caller aborted the whole run.
	if parentErr := parentCtx.Err(); parentErr != nil {
		return nil, nil, parentErr
	}

	var cleanupWarnings []Warning
	if options.CacheCleanup != CleanupNever && options.CacheCleaner != nil && completedScanCount(results) > 0 {
		if cleanupErr := options.CacheCleaner.Cleanup(ctx); cleanupErr != nil {
			if parentErr := parentCtx.Err(); parentErr != nil {
				return nil, nil, parentErr
			}
			if isContextError(cleanupErr) {
				return nil, nil, cleanupErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, ctxErr
			}
			cleanupWarnings = append(cleanupWarnings, Warning{
				Message: fmt.Sprintf("trivy cache cleanup failed after scanning inventory: %v", cleanupErr),
			})
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			if parentErr := parentCtx.Err(); parentErr != nil {
				return nil, nil, parentErr
			}
			return nil, nil, ctxErr
		}
	}

	var findings []model.Finding
	var warnings []Warning
	for index, result := range results {
		if result.err != nil {
			message := fmt.Sprintf("image scan failed: %v", result.err)
			if result.skipped {
				message = skippedCompletedJobMessage
			}
			warnings = append(warnings, Warning{
				ImageRef: images[index].ImageRef,
				Platform: images[index].Platform,
				Message:  message,
				Skipped:  result.skipped,
			})
			continue
		}
		findings = append(findings, result.findings...)
		warnings = append(warnings, result.warnings...)
	}
	warnings = append(warnings, cleanupWarnings...)
	return findings, warnings, nil
}

const skippedCompletedJobMessage = "image unavailable in registry (manifest unknown); referenced only by terminated standalone Jobs; scan skipped"

func workloadRef(ref model.ResourceRef) model.ResourceRef {
	ref.ContainerName, ref.ContainerType, ref.RestartPolicy = "", "", ""
	return ref
}

func completedJobResources(inventory *model.Inventory) map[model.ResourceRef]bool {
	completed := make(map[model.ResourceRef]bool)
	for _, resource := range inventory.Resources {
		ref := workloadRef(resource.Resource)
		completed[ref] = ref.APIVersion == "batch/v1" && ref.Kind == "Job" && resource.JobCompleted
	}
	return completed
}

func missingCompletedJobImage(err error, image inventoryImage, completed map[model.ResourceRef]bool) bool {
	if err == nil || isContextError(err) || len(image.Resources) == 0 {
		return false
	}
	// Require the registry's explicit missing-manifest response. Generic 404s,
	// authorization errors, and unavailable repositories are not sufficient.
	message := strings.ToLower(err.Error())
	if !strings.Contains(message, "manifest_unknown") && !strings.Contains(message, "manifest unknown") {
		return false
	}
	for _, ref := range image.Resources {
		if !completed[workloadRef(ref)] {
			return false
		}
	}
	return true
}

func completedScanCount(results []scanResult) int {
	var count int
	for _, result := range results {
		if result.completed {
			count++
		}
	}
	return count
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

type scanResult struct {
	findings  []model.Finding
	warnings  []Warning
	err       error
	completed bool
	skipped   bool
}

type inventoryImage struct {
	ImageRef        string
	NormalizedImage string
	Platform        string
	Resources       []model.ResourceRef
	SkipDirs        []string
}

type imageScanKey struct {
	imageRef string
	platform string
}

func imageScanLabel(imageRef, platform string) string {
	if platform != "" {
		return imageRef + " (" + platform + ")"
	}
	return imageRef
}

func orderedInventoryImages(inventory *model.Inventory) []inventoryImage {
	seen := map[imageScanKey]int{}
	var images []inventoryImage
	for _, image := range inventory.Images {
		if image.ImageRef == "" {
			continue
		}
		key := imageScanKey{imageRef: image.ImageRef, platform: image.Platform}
		index, ok := seen[key]
		if !ok {
			seen[key] = len(images)
			images = append(images, inventoryImage{
				ImageRef:        image.ImageRef,
				NormalizedImage: image.NormalizedImage,
				Platform:        image.Platform,
				Resources:       append([]model.ResourceRef(nil), image.Resources...),
				SkipDirs:        append([]string(nil), image.SkipDirs...),
			})
			continue
		}

		if images[index].NormalizedImage == "" {
			images[index].NormalizedImage = image.NormalizedImage
		}
		images[index].Resources = append(images[index].Resources, image.Resources...)
		images[index].SkipDirs = mergeStrings(images[index].SkipDirs, image.SkipDirs)
	}
	return images
}

func scanInventoryImage(ctx context.Context, runner Runner, image inventoryImage, timeout time.Duration) ([]model.Finding, error) {
	if optionRunner, ok := runner.(OptionRunner); ok {
		return optionRunner.ScanImageWithOptions(ctx, image.ImageRef, timeout, ScanImageOptions{
			SkipDirs: append([]string(nil), image.SkipDirs...),
			Platform: image.Platform,
		})
	}
	return runner.ScanImage(ctx, image.ImageRef, timeout)
}

func scanInventoryImageWithRetry(ctx context.Context, runner Runner, image inventoryImage, timeout time.Duration, retryDelays []time.Duration, logger *log.Logger) ([]model.Finding, error) {
	totalAttempts := len(retryDelays) + 1
	for attempt := 1; ; attempt++ {
		findings, err := scanInventoryImage(ctx, runner, image, timeout)
		if err == nil {
			return findings, nil
		}
		if attempt >= totalAttempts || !looksLikeTransientImageScanFailure(err) || isContextError(err) {
			return nil, err
		}
		delay := retryDelays[attempt-1]
		logger.Warn("%s scan attempt %d/%d failed; retrying in %s: %v", image.ImageRef, attempt, totalAttempts, delay, err)
		if waitErr := waitRetryDelay(ctx, delay); waitErr != nil {
			return nil, waitErr
		}
	}
}

func looksLikeTransientImageScanFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, sig := range []string{
		"unexpected eof",
		"connection reset",
		"connection refused",
		"i/o timeout",
		"tls handshake timeout",
		"timeout awaiting response headers",
		"temporary failure",
		"temporarily unavailable",
		"too many requests",
		"429",
		"500 internal server",
		"502 bad gateway",
		"503 service unavailable",
		"504 gateway timeout",
	} {
		if strings.Contains(msg, sig) {
			return true
		}
	}
	return false
}

func waitRetryDelay(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func mergeStrings(existing, added []string) []string {
	if len(added) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(added))
	result := append([]string(nil), existing...)
	for _, value := range result {
		seen[value] = struct{}{}
	}
	for _, value := range added {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func (report trivyReport) findings(image string) []model.Finding {
	var findings []model.Finding
	for _, result := range report.Results {
		for _, vulnerability := range result.Vulnerabilities {
			findings = append(findings, findingFromTrivyVulnerability(vulnerability, image, result))
		}
		for _, modified := range result.ModifiedFindings {
			if modified.Type != "" && modified.Type != "vulnerability" {
				continue
			}
			finding := findingFromTrivyVulnerability(modified.Finding, image, result)
			finding.Suppressed = true
			finding.Suppression = &model.Suppression{
				Source:          "vex",
				Status:          modified.Status,
				Justification:   modified.Statement,
				StatementSource: modified.Source,
			}
			findings = append(findings, finding)
		}
	}
	return findings
}

func findingFromTrivyVulnerability(vulnerability trivyVulnerability, image string, result trivyResult) model.Finding {
	pkg := matchingTrivyPackage(result.Packages, vulnerability)
	packagePath := vulnerability.PkgPath
	packageRelationship := ""
	if pkg != nil {
		if packagePath == "" {
			packagePath = pkg.FilePath
		}
		packageRelationship = pkg.Relationship
	}

	return model.Finding{
		ID:                  vulnerability.VulnerabilityID,
		ImageRef:            image,
		Target:              result.Target,
		TargetClass:         result.Class,
		TargetType:          result.Type,
		PackageID:           vulnerability.PkgID,
		PackageName:         vulnerability.PkgName,
		PackagePURL:         vulnerability.PkgIdentifier.PURL,
		PackageUID:          vulnerability.PkgIdentifier.UID,
		PackagePath:         packagePath,
		PackageRelationship: packageRelationship,
		InstalledVersion:    vulnerability.InstalledVersion,
		FixedVersion:        vulnerability.FixedVersion,
		Severity:            vulnerability.Severity,
		SeveritySource:      vulnerability.SeveritySource,
		VendorSeverity:      vendorSeverityFromTrivy(vulnerability.VendorSeverity),
		Status:              vulnerability.Status,
		Title:               vulnerability.Title,
		Description:         vulnerability.Description,
		DataSource:          dataSourceFromTrivy(vulnerability.DataSource),
		PrimaryURL:          vulnerability.PrimaryURL,
		ScannerFingerprint:  vulnerability.Fingerprint,
		VendorIDs:           append([]string(nil), vulnerability.VendorIDs...),
		References:          append([]string(nil), vulnerability.References...),
		PublishedDate:       vulnerability.PublishedDate,
		LastModifiedDate:    vulnerability.LastModifiedDate,
		CVSSVector:          bestCVSSVector(vulnerability.CVSS),
		CVSS:                copyCVSSFromTrivy(vulnerability.CVSS),
	}
}

type trivyReport struct {
	Metadata trivyImageMetadata `json:"Metadata"`
	Results  []trivyResult      `json:"Results"`
}

type trivyResult struct {
	Vulnerabilities  []trivyVulnerability   `json:"Vulnerabilities"`
	ModifiedFindings []trivyModifiedFinding `json:"ExperimentalModifiedFindings"`
	Packages         []trivyPackage         `json:"Packages"`
	CustomResources  []trivyCustomResource  `json:"CustomResources"`
	Target           string                 `json:"Target"`
	Class            string                 `json:"Class"`
	Type             string                 `json:"Type"`
}

type trivyVulnerability struct {
	VulnerabilityID string             `json:"VulnerabilityID"`
	VendorIDs       []string           `json:"VendorIDs"`
	PkgID           string             `json:"PkgID"`
	PkgName         string             `json:"PkgName"`
	PkgPath         string             `json:"PkgPath"`
	PkgIdentifier   trivyPkgIdentifier `json:"PkgIdentifier"`
	Layer           struct {
		Digest string `json:"Digest"`
	} `json:"Layer"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Severity         string               `json:"Severity"`
	SeveritySource   string               `json:"SeveritySource"`
	VendorSeverity   map[string]int       `json:"VendorSeverity"`
	Status           string               `json:"Status"`
	Title            string               `json:"Title"`
	Description      string               `json:"Description"`
	PrimaryURL       string               `json:"PrimaryURL"`
	DataSource       *trivyDataSource     `json:"DataSource"`
	Fingerprint      string               `json:"Fingerprint"`
	References       []string             `json:"References"`
	PublishedDate    *time.Time           `json:"PublishedDate"`
	LastModifiedDate *time.Time           `json:"LastModifiedDate"`
	CVSS             map[string]trivyCVSS `json:"CVSS"`
}

type trivyPkgIdentifier struct {
	PURL string `json:"PURL"`
	UID  string `json:"UID"`
}

type trivyPackage struct {
	ID           string             `json:"ID"`
	Identifier   trivyPkgIdentifier `json:"Identifier"`
	Relationship string             `json:"Relationship"`
	FilePath     string             `json:"FilePath"`
}

type trivyDataSource struct {
	ID     string `json:"ID"`
	Name   string `json:"Name"`
	URL    string `json:"URL"`
	BaseID string `json:"BaseID"`
}

func matchingTrivyPackage(packages []trivyPackage, vulnerability trivyVulnerability) *trivyPackage {
	if vulnerability.PkgID != "" {
		for i := range packages {
			if packages[i].ID == vulnerability.PkgID {
				return &packages[i]
			}
		}
	}
	if vulnerability.PkgIdentifier.UID != "" {
		for i := range packages {
			if packages[i].Identifier.UID == vulnerability.PkgIdentifier.UID {
				return &packages[i]
			}
		}
	}
	if vulnerability.PkgIdentifier.PURL != "" {
		for i := range packages {
			if packages[i].Identifier.PURL == vulnerability.PkgIdentifier.PURL {
				return &packages[i]
			}
		}
	}
	return nil
}

func dataSourceFromTrivy(source *trivyDataSource) *model.VulnerabilityDataSource {
	if source == nil || (source.ID == "" && source.Name == "" && source.URL == "" && source.BaseID == "") {
		return nil
	}
	return &model.VulnerabilityDataSource{
		ID:     source.ID,
		Name:   source.Name,
		URL:    source.URL,
		BaseID: source.BaseID,
	}
}

func vendorSeverityFromTrivy(values map[string]int) map[string]string {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]string, len(values))
	for source, severity := range values {
		result[source] = trivySeverityName(severity)
	}
	return result
}

func trivySeverityName(value int) string {
	switch value {
	case 0:
		return "UNKNOWN"
	case 1:
		return "LOW"
	case 2:
		return "MEDIUM"
	case 3:
		return "HIGH"
	case 4:
		return "CRITICAL"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", value)
	}
}

type trivyModifiedFinding struct {
	Type      string             `json:"Type"`
	Status    string             `json:"Status"`
	Statement string             `json:"Statement"`
	Source    string             `json:"Source"`
	Finding   trivyVulnerability `json:"Finding"`
}

type trivyCVSS = model.CVSSInfo

func copyCVSSFromTrivy(values map[string]trivyCVSS) map[string]model.CVSSInfo {
	if len(values) == 0 {
		return nil
	}
	copied := make(map[string]model.CVSSInfo, len(values))
	for source, value := range values {
		clone := value
		clone.V2Score = copyFloat64(value.V2Score)
		clone.V3Score = copyFloat64(value.V3Score)
		clone.V40Score = copyFloat64(value.V40Score)
		copied[source] = clone
	}
	return copied
}

func copyFloat64(value *float64) *float64 {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

// bestCVSSVector returns a single CVSS base vector, preferring NVD, then Red Hat,
// then GHSA, then any remaining source in a deterministic order. v3 vectors are
// preferred over v4 because the report's automatability heuristic is expressed in
// v3 base metrics (the AV/AC/PR/UI metric names are shared by both versions).
func bestCVSSVector(cvss map[string]trivyCVSS) string {
	if len(cvss) == 0 {
		return ""
	}
	preferred := []string{"nvd", "redhat", "ghsa"}
	pick := func(get func(trivyCVSS) string) string {
		for _, vendor := range preferred {
			if c, ok := cvss[vendor]; ok {
				if v := get(c); v != "" {
					return v
				}
			}
		}
		keys := make([]string, 0, len(cvss))
		for key := range cvss {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if v := get(cvss[key]); v != "" {
				return v
			}
		}
		return ""
	}
	if v := pick(func(c trivyCVSS) string { return c.V3Vector }); v != "" {
		return v
	}
	return pick(func(c trivyCVSS) string { return c.V40Vector })
}

// dockerEnv returns the DOCKER_CONFIG environment entry that points Trivy at the
// generated registry credentials, or nil when no credentials were assembled.
func (r TrivyRunner) dockerEnv() []string {
	if r.DockerConfigDir == "" {
		return nil
	}
	return []string{"DOCKER_CONFIG=" + r.DockerConfigDir}
}

func (r TrivyRunner) imageCommandRunner(image string) CommandRunner {
	if r.CommandRunner != nil {
		return r.CommandRunner
	}
	return execCommandRunner{extraEnv: r.registryEnv(image)}
}

// registryEnv augments the host-scoped Docker config with Trivy's explicit
// credential variables. Trivy does not consistently consume generated Docker
// configs for every registry implementation, while its explicit credential
// path is stable. Credentials are selected for one image host at a time so they
// are never offered to an unrelated registry.
func (r TrivyRunner) registryEnv(image string) []string {
	env := r.dockerEnv()
	ref, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return env
	}
	auth, ok := r.RegistryAuths[reference.Domain(ref)]
	if !ok || (auth.Username == "" && auth.Password == "") {
		return env
	}
	return append(env,
		"TRIVY_USERNAME="+auth.Username,
		"TRIVY_PASSWORD="+auth.Password,
	)
}

type execCommandRunner struct {
	extraEnv []string
}

func (r execCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(r.extraEnv) > 0 {
		cmd.Env = append(os.Environ(), r.extraEnv...)
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}
