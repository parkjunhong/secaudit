// =======================================
// @author : parkjunhong77@gmail.com
// @title : 순수 Go 네이티브 OS 패키지 버전 비교 엔진 (deb/rpm/apk/alpm)
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package version은 외부 서브프로세스(dpkg --compare-versions, vercmp 등) 없이
// 순수 Go 인메모리 연산으로 Debian, RPM, Alpine(APK), Arch(ALPM) 패키지 버전을 비교합니다.
package version

import (
	"strconv"
	"strings"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

// Compare는 패키지 매니저 유형(dpkg, rpm, zypper, apk, pacman)에 맞는 버전 비교를 수행합니다.
// 반환값은 a < b 이면 -1, a == b 이면 0, a > b 이면 1 입니다.
func Compare(pkgMgr, a, b string) int {
	switch strings.ToLower(strings.TrimSpace(pkgMgr)) {
	case "dpkg", "deb", "apt":
		return CompareDeb(a, b)
	case "rpm", "dnf", "yum", "zypper":
		return CompareRPM(a, b)
	case "apk", "alpine":
		return CompareAPK(a, b)
	case "pacman", "alpm", "arch":
		return CompareALPM(a, b)
	default:
		return CompareDeb(a, b)
	}
}

// CompareGE는 a >= b 여부를 반환합니다. 어느 한쪽이 빈 문자열이면 false를 반환합니다.
func CompareGE(pkgMgr, a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return Compare(pkgMgr, a, b) >= 0
}

// CompareDeb는 Debian Policy §5.6.12 (dpkg --compare-versions) 규격으로 두 버전을 비교합니다.
func CompareDeb(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, upA, revA := splitDebVersion(a)
	epB, upB, revB := splitDebVersion(b)

	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	if cmp := compareDebSegment(upA, upB); cmp != 0 {
		return cmp
	}
	return compareDebSegment(revA, revB)
}

func splitDebVersion(v string) (epoch int, upstream, revision string) {
	if idx := strings.IndexByte(v, ':'); idx >= 0 {
		if parsed, err := strconv.Atoi(v[:idx]); err == nil && parsed >= 0 {
			epoch = parsed
			v = v[idx+1:]
		}
	}
	if idx := strings.LastIndexByte(v, '-'); idx >= 0 {
		upstream = v[:idx]
		revision = v[idx+1:]
	} else {
		upstream = v
	}
	return epoch, upstream, revision
}

func debCharOrder(c byte) int {
	if c == '~' {
		return -1
	}
	if isASCIIAlpha(c) {
		return int(c)
	}
	return int(c) + 256
}

func compareDebSegment(a, b string) int {
	i, j := 0, 0
	na, nb := len(a), len(b)

	for i < na || j < nb {
		// 1) 비숫자 영역 비교
		for (i < na && !isASCIIDigit(a[i])) || (j < nb && !isASCIIDigit(b[j])) {
			var ca, cb int
			if i < na && !isASCIIDigit(a[i]) {
				ca = debCharOrder(a[i])
				i++
			}
			if j < nb && !isASCIIDigit(b[j]) {
				cb = debCharOrder(b[j])
				j++
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
		}

		// 2) 선행 0 스킵
		for i < na && a[i] == '0' {
			i++
		}
		for j < nb && b[j] == '0' {
			j++
		}

		// 3) 숫자 영역 비교 (자릿수 우선, 동일 시 사전순)
		firstDiff := 0
		for i < na && j < nb && isASCIIDigit(a[i]) && isASCIIDigit(b[j]) {
			if firstDiff == 0 && a[i] != b[j] {
				if a[i] < b[j] {
					firstDiff = -1
				} else {
					firstDiff = 1
				}
			}
			i++
			j++
		}
		if i < na && isASCIIDigit(a[i]) {
			return 1
		}
		if j < nb && isASCIIDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

// CompareRPM은 RPM rpmvercmp 알고리즘(epoch:version-release, ~ 및 ^ 규칙 포함)으로 비교합니다.
func CompareRPM(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, verA, relA := splitDebVersion(a)
	epB, verB, relB := splitDebVersion(b)

	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	if cmp := rpmVerCmp(verA, verB); cmp != 0 {
		return cmp
	}
	if relA == "" && relB == "" {
		return 0
	}
	return rpmVerCmp(relA, relB)
}

func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	na, nb := len(a), len(b)

	for i < na || j < nb {
		for i < na && !isASCIIAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < nb && !isASCIIAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}

		// '~' 는 문자열 끝보다도 낮음
		if (i < na && a[i] == '~') || (j < nb && b[j] == '~') {
			if i >= na || a[i] != '~' {
				return 1
			}
			if j >= nb || b[j] != '~' {
				return -1
			}
			i++
			j++
			continue
		}

		// '^' 는 문자열 끝보다 높지만 일반 세그먼트보다 낮음
		if (i < na && a[i] == '^') || (j < nb && b[j] == '^') {
			if i >= na {
				return -1
			}
			if j >= nb {
				return 1
			}
			if a[i] != '^' {
				return 1
			}
			if b[j] != '^' {
				return -1
			}
			i++
			j++
			continue
		}

		if i >= na || j >= nb {
			break
		}

		isNumA := isASCIIDigit(a[i])
		isNumB := isASCIIDigit(b[j])

		startA, startB := i, j
		if isNumA {
			for i < na && isASCIIDigit(a[i]) {
				i++
			}
		} else {
			for i < na && isASCIIAlpha(a[i]) {
				i++
			}
		}
		if isNumB {
			for j < nb && isASCIIDigit(b[j]) {
				j++
			}
		} else {
			for j < nb && isASCIIAlpha(b[j]) {
				j++
			}
		}

		if isNumA != isNumB {
			if isNumA {
				return 1
			}
			return -1
		}

		segA := a[startA:i]
		segB := b[startB:j]

		if isNumA {
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				if len(segA) > len(segB) {
					return 1
				}
				return -1
			}
		}
		if segA != segB {
			if segA > segB {
				return 1
			}
			return -1
		}
	}

	if i >= na && j >= nb {
		return 0
	}
	if i >= na {
		return -1
	}
	return 1
}

// CompareALPM은 Arch Linux libalpm (vercmp) 규격으로 두 패키지 버전을 비교합니다.
func CompareALPM(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	epA, verA, relA := splitDebVersion(a)
	epB, verB, relB := splitDebVersion(b)

	if epA != epB {
		if epA < epB {
			return -1
		}
		return 1
	}
	if cmp := alpmVerCmp(verA, verB); cmp != 0 {
		return cmp
	}
	if relA == "" || relB == "" {
		return 0
	}
	return alpmVerCmp(relA, relB)
}

func alpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	na, nb := len(a), len(b)

	for i < na && j < nb {
		sepStartA, sepStartB := i, j
		for i < na && !isASCIIAlnum(a[i]) {
			i++
		}
		for j < nb && !isASCIIAlnum(b[j]) {
			j++
		}
		sepA := i - sepStartA
		sepB := j - sepStartB
		if (sepA > 0) != (sepB > 0) {
			if sepA > 0 {
				return -1
			}
			return 1
		}
		if i >= na || j >= nb {
			break
		}

		isNumA := isASCIIDigit(a[i])
		isNumB := isASCIIDigit(b[j])
		startA, startB := i, j
		if isNumA {
			for i < na && isASCIIDigit(a[i]) {
				i++
			}
		} else {
			for i < na && isASCIIAlpha(a[i]) {
				i++
			}
		}
		if isNumB {
			for j < nb && isASCIIDigit(b[j]) {
				j++
			}
		} else {
			for j < nb && isASCIIAlpha(b[j]) {
				j++
			}
		}

		if isNumA != isNumB {
			if isNumA {
				return 1
			}
			return -1
		}

		segA := a[startA:i]
		segB := b[startB:j]
		if isNumA {
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				if len(segA) > len(segB) {
					return 1
				}
				return -1
			}
		}
		if segA != segB {
			if segA > segB {
				return 1
			}
			return -1
		}
	}

	if i >= na && j >= nb {
		return 0
	}
	if i < na {
		if !isASCIIAlpha(a[i]) {
			return 1
		}
		return -1
	}
	if !isASCIIAlpha(b[j]) {
		return -1
	}
	return 1
}

// CompareAPK는 Alpine Linux apk 패키지 버전 규격(프리릴리즈 서픽스 및 -rN 리비전 포함)으로 비교합니다.
func CompareAPK(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == b {
		return 0
	}
	baseA, sufA, revA := splitAPKVersion(a)
	baseB, sufB, revB := splitAPKVersion(b)

	if cmp := compareAPKBase(baseA, baseB); cmp != 0 {
		return cmp
	}
	if cmp := compareAPKSuffixes(sufA, sufB); cmp != 0 {
		return cmp
	}
	if revA != revB {
		if revA < revB {
			return -1
		}
		return 1
	}
	return 0
}

type apkSuffix struct {
	rank int
	num  int
}

var apkSuffixRank = map[string]int{
	"alpha": -4,
	"beta":  -3,
	"pre":   -2,
	"rc":    -1,
	"cvs":   1,
	"svn":   2,
	"git":   3,
	"hg":    4,
	"p":     5,
}

func splitAPKVersion(v string) (base string, suffixes []apkSuffix, rev int) {
	if idx := strings.LastIndex(v, "-r"); idx >= 0 {
		if r, err := strconv.Atoi(v[idx+2:]); err == nil && r >= 0 {
			rev = r
			v = v[:idx]
		}
	}
	parts := strings.Split(v, "_")
	base = parts[0]
	for _, p := range parts[1:] {
		nameEnd := 0
		for nameEnd < len(p) && isASCIIAlpha(p[nameEnd]) {
			nameEnd++
		}
		name := strings.ToLower(p[:nameEnd])
		num := 0
		if nameEnd < len(p) {
			if parsed, err := strconv.Atoi(p[nameEnd:]); err == nil {
				num = parsed
			}
		}
		if r, ok := apkSuffixRank[name]; ok {
			suffixes = append(suffixes, apkSuffix{rank: r, num: num})
		}
	}
	return base, suffixes, rev
}

func compareAPKBase(a, b string) int {
	partsA := strings.Split(a, ".")
	partsB := strings.Split(b, ".")
	maxLen := len(partsA)
	if len(partsB) > maxLen {
		maxLen = len(partsB)
	}
	for idx := 0; idx < maxLen; idx++ {
		var sa, sb string
		if idx < len(partsA) {
			sa = partsA[idx]
		}
		if idx < len(partsB) {
			sb = partsB[idx]
		}
		if cmp := rpmVerCmp(sa, sb); cmp != 0 {
			return cmp
		}
	}
	return 0
}

func compareAPKSuffixes(a, b []apkSuffix) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i].rank != b[i].rank {
			if a[i].rank < b[i].rank {
				return -1
			}
			return 1
		}
		if a[i].num != b[i].num {
			if a[i].num < b[i].num {
				return -1
			}
			return 1
		}
	}
	if len(a) == len(b) {
		return 0
	}
	if len(a) > len(b) {
		if a[minLen].rank < 0 {
			return -1
		}
		return 1
	}
	if b[minLen].rank < 0 {
		return 1
	}
	return -1
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || isASCIIAlpha(c)
}
