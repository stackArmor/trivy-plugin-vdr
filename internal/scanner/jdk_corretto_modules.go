package scanner

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// correttoVersion represents an exact Amazon Corretto build tuple across all
// Corretto versioning eras (Corretto 8, classic 11-25, and Oct 2026+ 11-27).
type correttoVersion struct {
	Major    int
	Minor    int
	Security int
	Patch    int
	Build    int
	Rev      int
}

func (v correttoVersion) String() string {
	if v.Patch > 0 {
		return fmt.Sprintf("%d.%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Patch, v.Build, v.Rev)
	}
	return fmt.Sprintf("%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Build, v.Rev)
}

func (v correttoVersion) Compare(other correttoVersion) int {
	if c := cmp.Compare(v.Major, other.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Minor, other.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Security, other.Security); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Patch, other.Patch); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Build, other.Build); c != 0 {
		return c
	}
	return cmp.Compare(v.Rev, other.Rev)
}

func isCorrettoRelease(rel jdkReleaseResourceData) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rel.ImplementorVersion)), "corretto-") {
		return true
	}
	return strings.Contains(strings.ToLower(rel.Implementor), "amazon")
}

func parseCorrettoRelease(rel jdkReleaseResourceData) (correttoVersion, bool) {
	if !isCorrettoRelease(rel) {
		return correttoVersion{}, false
	}

	var refNums []int
	var refBuild int
	var refHasBuild bool
	if p, err := parseJDKVersion(rel.Version); err == nil {
		refNums = p.nums
		refBuild = p.build
		refHasBuild = p.hasBuild
	}
	var refPatch int
	if len(refNums) >= 4 {
		refPatch = refNums[3]
	}

	impVer := strings.TrimSpace(rel.ImplementorVersion)
	if len(impVer) > len("corretto-") && strings.EqualFold(impVer[:len("corretto-")], "corretto-") {
		raw := impVer[len("corretto-"):]
		raw, _, _ = strings.Cut(raw, "-")
		if nums, ok := parseCorrettoDotInts(raw); ok {
			switch len(nums) {
			case 4:
				if nums[0] == 8 {
					return correttoVersion{
						Major:    8,
						Security: nums[1],
						Build:    nums[2],
						Rev:      nums[3],
					}, true
				}
			case 5:
				isNewScheme := false
				switch {
				case refPatch > 0 && nums[3] == refPatch:
					isNewScheme = true
				case nums[3] == 0:
					isNewScheme = true
				case refHasBuild && nums[3] == refBuild && nums[4] != refBuild:
					isNewScheme = false
				case refHasBuild && nums[4] == refBuild && nums[3] != refBuild:
					isNewScheme = true
				case refPatch > 0:
					isNewScheme = true
				}
				if isNewScheme {
					return correttoVersion{
						Major:    nums[0],
						Minor:    nums[1],
						Security: nums[2],
						Patch:    nums[3],
						Build:    nums[4],
						Rev:      1,
					}, true
				}
				return correttoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Build:    nums[3],
					Rev:      nums[4],
				}, true
			case 6:
				return correttoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Patch:    nums[3],
					Build:    nums[4],
					Rev:      nums[5],
				}, true
			}
		}
	}

	if len(refNums) >= 1 && refNums[0] >= 8 {
		cv := correttoVersion{
			Major: refNums[0],
			Build: refBuild,
			Rev:   1,
		}
		if len(refNums) >= 2 {
			cv.Minor = refNums[1]
		}
		if len(refNums) >= 3 {
			cv.Security = refNums[2]
		}
		if len(refNums) >= 4 {
			cv.Patch = refNums[3]
		}
		return cv, true
	}

	return correttoVersion{}, false
}

func parseCorrettoCanonical(s string) (correttoVersion, bool) {
	s = strings.TrimSpace(s)
	beforePlus, afterPlus, hasPlus := strings.Cut(s, "+")
	if !hasPlus {
		return correttoVersion{}, false
	}
	nums, ok := parseCorrettoDotInts(beforePlus)
	if !ok || len(nums) < 3 || len(nums) > 4 {
		return correttoVersion{}, false
	}
	buildStr, revStr, hasDash := strings.Cut(afterPlus, "-")
	if !hasDash || !isCorrettoDigits(buildStr) || !isCorrettoDigits(revStr) {
		return correttoVersion{}, false
	}
	build, err1 := strconv.Atoi(buildStr)
	rev, err2 := strconv.Atoi(revStr)
	if err1 != nil || err2 != nil {
		return correttoVersion{}, false
	}
	cv := correttoVersion{
		Major:    nums[0],
		Minor:    nums[1],
		Security: nums[2],
		Build:    build,
		Rev:      rev,
	}
	if len(nums) == 4 {
		cv.Patch = nums[3]
	}
	return cv, true
}

func parseCorrettoRPMVersion(rpmVer string) (correttoVersion, bool) {
	s := strings.TrimSpace(rpmVer)
	if _, afterEpoch, hasEpoch := strings.Cut(s, ":"); hasEpoch {
		s = afterEpoch
	}
	verPart, relPart, hasDash := strings.Cut(s, "-")
	if !hasDash || verPart == "" {
		return correttoVersion{}, false
	}
	rev := 1
	if digits := leadingCorrettoDigits(relPart); digits != "" {
		if r, err := strconv.Atoi(digits); err == nil {
			rev = r
		}
	}

	if after8, ok := strings.CutPrefix(verPart, "1.8.0_"); ok {
		updStr, buildStr, hasB := strings.Cut(after8, ".b")
		if !hasB || !isCorrettoDigits(updStr) || !isCorrettoDigits(buildStr) {
			return correttoVersion{}, false
		}
		upd, err1 := strconv.Atoi(updStr)
		bld, err2 := strconv.Atoi(buildStr)
		if err1 != nil || err2 != nil {
			return correttoVersion{}, false
		}
		return correttoVersion{
			Major:    8,
			Security: upd,
			Build:    bld,
			Rev:      rev,
		}, true
	}

	if base, buildStr, hasPlus := strings.Cut(verPart, "+"); hasPlus {
		nums, ok := parseCorrettoDotInts(base)
		if !ok || len(nums) < 3 || len(nums) > 4 || !isCorrettoDigits(buildStr) {
			return correttoVersion{}, false
		}
		bld, err := strconv.Atoi(buildStr)
		if err != nil {
			return correttoVersion{}, false
		}
		cv := correttoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Build:    bld,
			Rev:      rev,
		}
		if len(nums) == 4 {
			cv.Patch = nums[3]
		}
		return cv, true
	}

	if nums, ok := parseCorrettoDotInts(verPart); ok && len(nums) == 5 {
		return correttoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Patch:    nums[3],
			Build:    nums[4],
			Rev:      rev,
		}, true
	}

	return correttoVersion{}, false
}

func isCorrettoVulnerable(installed correttoVersion, adv jdkAdvisory) bool {
	if adv.FixedVersion == "" {
		return true
	}
	fixed, ok := parseCorrettoCanonical(adv.FixedVersion)
	if !ok {
		return false
	}
	return installed.Compare(fixed) < 0
}

func parseCorrettoDotInts(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if !isCorrettoDigits(p) {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func isCorrettoDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func leadingCorrettoDigits(s string) string {
	var i int
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// oracleComponentModules maps unambiguous Oracle Java SE advisory component names
// to the JPMS module(s) required for the vulnerability to apply. Core/broad
// components are intentionally omitted (fail-open).
var oracleComponentModules = map[string][]string{
	"2d":                      {"java.desktop"},
	"awt":                     {"java.desktop"},
	"swing":                   {"java.desktop"},
	"imageio":                 {"java.desktop"},
	"sound":                   {"java.desktop"},
	"javafx":                  {"javafx.base", "javafx.graphics", "javafx.controls", "javafx.web", "javafx.fxml", "javafx.media", "javafx.swing"},
	"jaxp":                    {"java.xml"},
	"jndi":                    {"java.naming"},
	"rmi":                     {"java.rmi", "java.management.rmi"},
	"jgss":                    {"java.security.jgss", "jdk.security.jgss"},
	"kerberos":                {"java.security.jgss", "jdk.security.jgss"},
	"lightweight http server": {"jdk.httpserver"},
	"jdbc":                    {"java.sql", "java.sql.rowset"},
	"javadoc":                 {"jdk.javadoc"},
	"scripting":               {"java.scripting", "jdk.scripting.nashorn"},
}

func requiredJDKModules(description string) []string {
	if description == "" {
		return nil
	}
	lower := strings.ToLower(description)
	if !strings.Contains(lower, "java se") && !strings.Contains(lower, "openjdk") {
		return nil
	}
	var compRaw string
	for _, prefix := range []string{"(component:", "(subcomponent:"} {
		idx := strings.Index(lower, prefix)
		if idx < 0 {
			continue
		}
		rest := lower[idx+len(prefix):]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			continue
		}
		compRaw = strings.TrimSpace(rest[:end])
		break
	}
	if compRaw == "" {
		return nil
	}
	var required []string
	for part := range strings.SplitSeq(compRaw, ",") {
		comp := strings.TrimSpace(part)
		if comp == "" {
			continue
		}
		mods, ok := oracleComponentModules[comp]
		if !ok {
			return nil
		}
		for _, m := range mods {
			if !slices.Contains(required, m) {
				required = append(required, m)
			}
		}
	}
	return required
}

func jdkModulesMatch(installedModules, requiredModules []string) bool {
	if len(installedModules) == 0 || len(requiredModules) == 0 {
		return true
	}
	for _, req := range requiredModules {
		if slices.Contains(installedModules, req) {
			return true
		}
	}
	return false
}
