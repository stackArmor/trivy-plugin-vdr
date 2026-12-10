package scanner

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// jdkAdvisory mirrors the subset of Trivy DB advisory fields needed for OpenJDK matching.
type jdkAdvisory struct {
	VulnerabilityID    string
	VendorIDs          []string
	Severity           int
	Status             int
	FixedVersion       string
	VulnerableVersions []string
	PatchedVersions    []string
	UnaffectedVersions []string
	DataSource         *trivyDataSource
}

type parsedJDKVersion struct {
	nums     []int
	pre      string
	build    int
	hasBuild bool
}

func parseJDKVersion(s string) (parsedJDKVersion, error) {
	s = strings.TrimSpace(s)
	beforePlus, afterPlus, hasPlus := strings.Cut(s, "+")
	base, preAndOpt, hasDash := strings.Cut(beforePlus, "-")

	parts := strings.Split(base, ".")
	if len(parts) == 0 || parts[0] == "" {
		return parsedJDKVersion{}, fmt.Errorf("empty version %q", s)
	}
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		if !isAllJDKDigits(p) {
			return parsedJDKVersion{}, fmt.Errorf("invalid segment %q in %q", p, s)
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return parsedJDKVersion{}, fmt.Errorf("invalid segment %q in %q: %w", p, s, err)
		}
		nums = append(nums, n)
	}
	for len(nums) > 1 && nums[len(nums)-1] == 0 {
		nums = nums[:len(nums)-1]
	}

	var pre string
	if hasDash {
		pre, _, _ = strings.Cut(preAndOpt, "-")
		if pre == "" {
			return parsedJDKVersion{}, fmt.Errorf("empty pre-release in %q", s)
		}
	}

	var build int
	var hasBuild bool
	if hasPlus {
		buildStr, _, _ := strings.Cut(afterPlus, "-")
		if buildStr != "" {
			if !isAllJDKDigits(buildStr) {
				return parsedJDKVersion{}, fmt.Errorf("invalid build %q in %q", buildStr, s)
			}
			b, err := strconv.Atoi(buildStr)
			if err != nil {
				return parsedJDKVersion{}, fmt.Errorf("invalid build %q in %q: %w", buildStr, s, err)
			}
			build = b
			hasBuild = true
		}
	}

	return parsedJDKVersion{nums: nums, pre: pre, build: build, hasBuild: hasBuild}, nil
}

func compareJDKVersions(a, b parsedJDKVersion) int {
	maxLen := max(len(a.nums), len(b.nums))
	for i := range maxLen {
		var av, bv int
		if i < len(a.nums) {
			av = a.nums[i]
		}
		if i < len(b.nums) {
			bv = b.nums[i]
		}
		if c := cmp.Compare(av, bv); c != 0 {
			return c
		}
	}
	if c := compareJDKPre(a.pre, b.pre); c != 0 {
		return c
	}
	switch {
	case !a.hasBuild && !b.hasBuild:
		return 0
	case !a.hasBuild:
		return -1
	case !b.hasBuild:
		return 1
	default:
		return cmp.Compare(a.build, b.build)
	}
}

func compareJDKPre(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1 // GA > pre-release
	}
	if b == "" {
		return -1 // pre-release < GA
	}
	aNum := isAllJDKDigits(a)
	bNum := isAllJDKDigits(b)
	switch {
	case aNum && bNum:
		return compareNumericJDKStrings(a, b)
	case aNum:
		return -1 // JEP 322: numeric pre-release < non-numeric pre-release
	case bNum:
		return 1
	default:
		return cmp.Compare(a, b)
	}
}

func compareNumericJDKStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return cmp.Compare(a, b)
}

func isAllJDKDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// matchJDKVersion checks whether an OpenJDK runtime version satisfies a constraint expression.
func matchJDKVersion(currentVersion, constraint string) (bool, error) {
	cur, err := parseJDKVersion(currentVersion)
	if err != nil {
		return false, err
	}
	for orGroup := range strings.SplitSeq(constraint, "||") {
		orGroup = strings.TrimSpace(orGroup)
		if orGroup == "" {
			continue
		}
		groupOK := true
		for term := range strings.SplitSeq(orGroup, ",") {
			term = strings.TrimSpace(term)
			if term == "" {
				continue
			}
			ok, err := checkJDKTerm(cur, term)
			if err != nil {
				return false, err
			}
			if !ok {
				groupOK = false
				break
			}
		}
		if groupOK {
			return true, nil
		}
	}
	return false, nil
}

func checkJDKTerm(cur parsedJDKVersion, term string) (bool, error) {
	op := "="
	rest := term
	for _, candidate := range []string{"<=", ">=", "==", "!=", "<", ">", "="} {
		if after, ok := strings.CutPrefix(term, candidate); ok {
			op = candidate
			rest = strings.TrimSpace(after)
			break
		}
	}
	target, err := parseJDKVersion(rest)
	if err != nil {
		return false, err
	}
	c := compareJDKVersions(cur, target)
	switch op {
	case "<":
		return c < 0, nil
	case "<=":
		return c <= 0, nil
	case ">":
		return c > 0, nil
	case ">=":
		return c >= 0, nil
	case "!=":
		return c != 0, nil
	case "=", "==":
		return c == 0, nil
	default:
		return false, fmt.Errorf("unsupported operator %q", op)
	}
}

func isJDKVulnerable(pkgVer string, adv jdkAdvisory) bool {
	if slices.Contains(adv.VulnerableVersions, "") || slices.Contains(adv.PatchedVersions, "") {
		return true
	}
	var matched bool
	var err error
	if len(adv.VulnerableVersions) > 0 {
		matched, err = matchJDKVersion(pkgVer, strings.Join(adv.VulnerableVersions, " || "))
		if err != nil || !matched {
			return false
		}
	}
	secure := slices.Concat(adv.PatchedVersions, adv.UnaffectedVersions)
	if len(secure) == 0 {
		return matched
	}
	isSecure, err := matchJDKVersion(pkgVer, strings.Join(secure, " || "))
	if err != nil {
		return false
	}
	return !isSecure
}

// debianJDKTarget maps an OpenJDK version to a Debian release and source package in trivy.db.
func debianJDKTarget(pkgVer string) (release, pkgName string, ok bool) {
	major, _, _ := strings.Cut(pkgVer, ".")
	major, _, _ = strings.Cut(major, "-")
	major, _, _ = strings.Cut(major, "+")
	switch major {
	case "8":
		return "10", "openjdk-8", true
	case "11":
		return "11", "openjdk-11", true
	case "17":
		return "12", "openjdk-17", true
	case "21":
		return "13", "openjdk-21", true
	case "25":
		return "13", "openjdk-25", true
	default:
		return "", "", false
	}
}

func convertDebianJDKAdvisory(adv jdkAdvisory) jdkAdvisory {
	out := adv
	if adv.FixedVersion == "" {
		out.VulnerableVersions = []string{">=0"}
		return out
	}
	upstream := stripDebianJDKRevision(adv.FixedVersion)
	out.FixedVersion = upstream
	out.VulnerableVersions = []string{"<" + upstream}
	out.PatchedVersions = []string{upstream}
	return out
}

func stripDebianJDKRevision(ver string) string {
	if _, afterEpoch, hasEpoch := strings.Cut(ver, ":"); hasEpoch {
		ver = afterEpoch
	}
	if idx := strings.LastIndex(ver, "-"); idx > 0 {
		ver = ver[:idx]
	}
	base, rest, hasPlus := strings.Cut(ver, "+")
	base, _, _ = strings.Cut(base, "~")
	if hasPlus {
		var i int
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i > 0 {
			if bNum, err := strconv.Atoi(rest[:i]); err == nil {
				return fmt.Sprintf("%s+%d", base, bNum)
			}
		}
	}
	return base
}
