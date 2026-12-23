// =======================================
// @author : parkjunhong77@gmail.com
// @title : OS 벤더 보안 권고 어댑터 및 능동 시스템 스캔 엔진
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package advisory는 Ubuntu(Canonical/Pro), Debian(Security Tracker), RHEL/Rocky/Alma(DNF),
// openSUSE/SLES(Zypper), Arch(Security Tracker/arch-audit), Alpine(Secfixes), macOS(softwareupdate/brew)의
// 보안 권고 조회, 능동적 전체 패치 스캔 및 자유 텍스트 식별자 추출 기능을 제공합니다.
package advisory

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/version"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.17.1"

// FindingStatus는 보안 권고/취약점 항목의 표준화된 감사 판정 상태입니다.
type FindingStatus string

// 표준 감사 판정 상태 상수입니다.
const (
	StatusResolved           FindingStatus = "resolved"
	StatusActionRequired     FindingStatus = "action_required"
	StatusPendingVendor      FindingStatus = "pending_vendor"
	StatusNotAffected        FindingStatus = "not_affected"
	StatusCheckRequired      FindingStatus = "check_required"
	StatusWaived             FindingStatus = "waived"
	StatusPermissionRequired FindingStatus = "permission_required"
)

// Severity는 취약점 심각도 등급입니다.
type Severity string

// 심각도 상수입니다.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityUnknown  Severity = "unknown"
)

// StatusEmoji는 판정 상태에 대응하는 시각 이모지를 반환합니다.
func StatusEmoji(st FindingStatus) string {
	switch st {
	case StatusResolved:
		return "✅"
	case StatusActionRequired:
		return "⚠️"
	case StatusPendingVendor:
		return "⏳"
	case StatusNotAffected:
		return "➖"
	case StatusWaived:
		return "🏷️"
	case StatusPermissionRequired:
		return "🔒"
	default:
		return "❓"
	}
}

// SeverityRank는 정렬 및 --fail-on 임계치 비교를 위한 심각도 수치 가중치를 반환합니다.
func SeverityRank(sev Severity) int {
	switch strings.ToLower(string(sev)) {
	case "critical":
		return 4
	case "high", "important":
		return 3
	case "medium", "moderate":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// NormalizeSeverity는 벤더별 심각도 표기(Important/Moderate/Negligible 등)를 표준 Severity로 정규화합니다.
func NormalizeSeverity(raw string) Severity {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "crit"):
		return SeverityCritical
	case strings.Contains(s, "high") || strings.Contains(s, "important"):
		return SeverityHigh
	case strings.Contains(s, "med") || strings.Contains(s, "moderate"):
		return SeverityMedium
	case strings.Contains(s, "low") || strings.Contains(s, "negligible"):
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// Result는 단일 보안 권고 또는 CVE 분석 결과입니다.
type Result struct {
	Advisory         string        `json:"advisory"`
	TitleShort       string        `json:"title_short"`
	TitleFull        string        `json:"title_full"`
	Status           FindingStatus `json:"status"`
	StatusText       string        `json:"status_text"`
	Severity         Severity      `json:"severity"`
	CVSS             float64       `json:"cvss,omitempty"`
	Package          string        `json:"package,omitempty"`
	InstalledVersion string        `json:"installed_version,omitempty"`
	FixedVersion     string        `json:"fixed_version,omitempty"`
	CVEs             []string      `json:"cves,omitempty"`
	Sources          []string      `json:"sources,omitempty"`
	Remediation      string        `json:"remediation,omitempty"`
	ReferenceURL     string        `json:"reference_url,omitempty"`
}

// HTTPDoer는 HTTP 요청 실행을 추상화하여 테스트 시 모킹을 지원합니다.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Endpoints는 벤더 보안 API 베이스 URL 설정입니다 (테스트용 오버라이드 지원).
type Endpoints struct {
	UbuntuBaseURL      string
	DebianTrackerURL   string
	ArchBaseURL        string
	AlpineSecfixesBase string
}

// DefaultEndpoints는 공식 벤더 보안 API 엔드포인트를 반환합니다.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		UbuntuBaseURL:      "https://ubuntu.com/security",
		DebianTrackerURL:   "https://security-tracker.debian.org/tracker/data/json",
		ArchBaseURL:        "https://security.archlinux.org",
		AlpineSecfixesBase: "https://secdb.alpinelinux.org",
	}
}

// Resolver는 다양한 OS 벤더 어댑터를 통합 실행하는 보안 권고 분석기입니다.
type Resolver struct {
	Runner    sysenv.CommandRunner
	HTTP      HTTPDoer
	Endpoints Endpoints
	UserAgent string

	mu               sync.Mutex
	debianTrackerDB  map[string]map[string]debianTrackerIssue
	debianLoaded     bool
	debianLoadFailed bool
	alpineSecDB      map[string]map[string][]string // pkg -> fixedVer -> []CVE
	alpineLoaded     bool
	alpineLoadFailed bool
}

// NewResolver는 표준 HTTP 클라이언트(환경 프록시 지원)를 갖춘 Resolver를 생성합니다.
func NewResolver(runner sysenv.CommandRunner, toolVersion string) *Resolver {
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	if toolVersion == "" {
		toolVersion = FileVersion
	}
	return &Resolver{
		Runner: runner,
		HTTP: &http.Client{
			Timeout: 12 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
			},
		},
		Endpoints: DefaultEndpoints(),
		UserAgent: "secaudit/" + toolVersion,
	}
}

var (
	cveRe         = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]+`)
	cveExactRe    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)
	usnExactRe    = regexp.MustCompile(`^USN-[0-9]+-[0-9]+$`)
	dsaDlaExactRe = regexp.MustCompile(`^(DSA|DLA)-[0-9]+-[0-9]+$`)
	rhsaExactRe   = regexp.MustCompile(`^(RHSA|RLSA|ALSA|FEDORA)-[0-9]{4}:?[0-9]+$`)
	asaExactRe    = regexp.MustCompile(`^(ASA-[0-9]{6}-[0-9]+|AVG-[0-9]+)$`)
	htExactRe     = regexp.MustCompile(`^HT[0-9]{6,}$`)

	multiIDExtractRe = regexp.MustCompile(`(?i)\b(CVE-[0-9]{4}-[0-9]+|USN-[0-9]+-[0-9]+|DSA-[0-9]+-[0-9]+|DLA-[0-9]+-[0-9]+|(?:RHSA|RLSA|ALSA|FEDORA)-[0-9]{4}:?[0-9]+|(?:openSUSE-SU|SUSE-SU)-[0-9]{4}:[0-9]+(?:-[0-9]+)?|ASA-[0-9]{6}-[0-9]+|AVG-[0-9]+|HT[0-9]{6,})\b`)

	dnfUpdateIDRe  = regexp.MustCompile(`^\s*Update ID\s*:\s*(.+)$`)
	dnfTitleRe     = regexp.MustCompile(`^\s*Title\s*:\s*(.+)$`)
	dnfSeverityRe  = regexp.MustCompile(`^\s*Severity\s*:\s*(.+)$`)
	dnfBannerSepRe = regexp.MustCompile(`^===+$`)
	dnfInstalledRe = regexp.MustCompile(`(?im)^\s*Installed\s*:\s*(true|false)`)
	dnfPkgLineRe   = regexp.MustCompile(`(?m)^\s*Packages\s*:.*\n(?:\s+([a-zA-Z0-9][^\s]*))`)
	dnfBannerPkgRe = regexp.MustCompile(`^[A-Za-z]+:\s*([a-zA-Z0-9._+-]+)\s+security`)
	dnfCVEBlockRe  = regexp.MustCompile(`(?m)^\s*CVEs?\s*:.*(?:\n.*){0,20}`)

	proPkgRe    = regexp.MustCompile(`(?s)affected source package is installed:.*?\n(?:\([0-9]+/[0-9]+\)\s+([^\s:]+))`)
	aptInstLine = regexp.MustCompile(`^Inst\s+(\S+)\s+\[([^\]]+)\]\s+\((\S+)\s+([^\)]+)\)`)
)

// ExtractIdentifiers는 보안 공지 메일이나 임의 텍스트에서 OS 권고번호 및 CVE 식별자를 중복 없이 순서대로 추출합니다.
func ExtractIdentifiers(raw string) []string {
	matches := multiIDExtractRe.FindAllString(raw, -1)
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		id := normalizeAdvisoryID(m)
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

func normalizeAdvisoryID(id string) string {
	trimmed := strings.TrimSpace(id)
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "OPENSUSE-SU-") {
		return "openSUSE-SU-" + upper[len("OPENSUSE-SU-"):]
	}
	return upper
}

// BuildRemediationCommand는 OS 패키지 매니저별 안전한 권고 조치 명령어(참고용 문자열)를 생성합니다.
func BuildRemediationCommand(pkgMgr, advisoryID, pkg string) string {
	switch pkgMgr {
	case "dpkg":
		if pkg != "" {
			return fmt.Sprintf("sudo apt-get update && sudo apt-get install --only-upgrade %s", pkg)
		}
		return "sudo apt-get update && sudo apt-get upgrade"
	case "rpm":
		if rhsaExactRe.MatchString(advisoryID) {
			return fmt.Sprintf("sudo dnf update --advisory=%s", advisoryID)
		}
		if pkg != "" {
			return fmt.Sprintf("sudo dnf upgrade %s", pkg)
		}
		return "sudo dnf update --security"
	case "zypper":
		if strings.Contains(advisoryID, "SUSE-SU") {
			return fmt.Sprintf("sudo zypper patch --advisory=%s", advisoryID)
		}
		if pkg != "" {
			return fmt.Sprintf("sudo zypper update %s", pkg)
		}
		return "sudo zypper patch --category security"
	case "pacman":
		if pkg != "" {
			return fmt.Sprintf("sudo pacman -Syu %s", pkg)
		}
		return "sudo pacman -Syu"
	case "apk":
		if pkg != "" {
			return fmt.Sprintf("sudo apk upgrade %s", pkg)
		}
		return "sudo apk upgrade"
	case "brew":
		if pkg != "" {
			return fmt.Sprintf("brew upgrade %s", pkg)
		}
		return "softwareupdate -i -a"
	default:
		return ""
	}
}

// Resolve는 단일 권고번호 또는 CVE를 현재 OS 환경에 맞춰 분석합니다.
func (r *Resolver) Resolve(ctx context.Context, advisoryID string, osInfo sysenv.OSInfo, online bool, dmap *sysenv.DpkgPackageMap) Result {
	id := normalizeAdvisoryID(advisoryID)
	res := Result{
		Advisory:   id,
		TitleShort: "Security Advisory: " + id,
		TitleFull:  "Security Advisory: " + id,
		Status:     StatusCheckRequired,
		StatusText: "확인 필요",
		Severity:   SeverityUnknown,
	}

	switch {
	case cveExactRe.MatchString(id):
		r.resolveCVE(ctx, id, osInfo, online, dmap, &res)
	case usnExactRe.MatchString(id):
		r.resolveUSN(ctx, id, osInfo, online, dmap, &res)
	case dsaDlaExactRe.MatchString(id):
		r.resolveDebianAdvisory(ctx, id, osInfo, online, dmap, &res)
	case rhsaExactRe.MatchString(id):
		r.resolveRHSA(ctx, id, online, &res)
	case strings.Contains(id, "SUSE-SU"):
		r.resolveSUSE(ctx, id, online, &res)
	case asaExactRe.MatchString(id):
		r.resolveArchAdvisory(ctx, id, online, &res)
	case htExactRe.MatchString(id):
		r.resolveMacOSAdvisory(ctx, id, online, &res)
	}

	if res.Status == StatusActionRequired && res.Remediation == "" {
		res.Remediation = BuildRemediationCommand(osInfo.PkgMgr, res.Advisory, res.Package)
	}
	return res
}

func (r *Resolver) fetchJSON(ctx context.Context, rawURL string, timeout time.Duration, retries int, out any) int {
	if r.HTTP == nil {
		return 0
	}
	lastCode := 0
	for attempt := 0; attempt <= retries; attempt++ {
		reqCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			reqCtx, cancel = context.WithTimeout(ctx, timeout)
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return 0
		}
		if r.UserAgent != "" {
			req.Header.Set("User-Agent", r.UserAgent)
		}
		req.Header.Set("Accept", "application/json")

		resp, err := r.HTTP.Do(req)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			lastCode = 0
		} else {
			code := resp.StatusCode
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
			closeErr := resp.Body.Close()
			if cancel != nil {
				cancel()
			}
			if closeErr != nil && readErr == nil {
				readErr = closeErr
			}
			lastCode = code
			if code == http.StatusNotFound {
				return http.StatusNotFound
			}
			if code == http.StatusOK && readErr == nil {
				if jsonErr := json.Unmarshal(body, out); jsonErr == nil {
					return http.StatusOK
				}
			}
		}

		if attempt < retries {
			select {
			case <-ctx.Done():
				return lastCode
			case <-time.After(400 * time.Millisecond):
			}
		}
	}
	return lastCode
}

// --- 1) CVE 분석 ---

type ubuntuCVEResponse struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Priority    string   `json:"priority"`
	CVSS3       float64  `json:"cvss3"`
	NoticesIDs  []string `json:"notices_ids"`
	Packages    []struct {
		Name     string `json:"name"`
		Statuses []struct {
			ReleaseCodename string `json:"release_codename"`
			Status          string `json:"status"`
			Description     string `json:"description"`
		} `json:"statuses"`
	} `json:"packages"`
}

func (r *Resolver) resolveCVE(ctx context.Context, cve string, osInfo sysenv.OSInfo, online bool, dmap *sysenv.DpkgPackageMap, res *Result) {
	res.TitleShort = fmt.Sprintf("CVE 단독 취약점 (%s)", cve)
	res.TitleFull = res.TitleShort
	res.Status = StatusCheckRequired
	res.StatusText = "체인지로그 점검 필요"
	res.CVEs = []string{cve}
	res.ReferenceURL = "https://nvd.nist.gov/vuln/detail/" + cve

	resolved := false

	// [Debian 전용]: Debian 배포판이면 Debian Security Tracker 우선
	if osInfo.OSType == "debian" && osInfo.DistroID == "debian" && online {
		if r.resolveCVEViaDebianTracker(ctx, cve, osInfo, dmap, res) {
			resolved = true
		}
	}

	// [Ubuntu/Debian]: Canonical 공식 보안 REST API
	if !resolved && osInfo.OSType == "debian" && online {
		var data ubuntuCVEResponse
		apiURL := strings.TrimRight(r.Endpoints.UbuntuBaseURL, "/") + "/cves/" + cve + ".json"
		code := r.fetchJSON(ctx, apiURL, 8*time.Second, 1, &data)
		if code == http.StatusOK {
			res.ReferenceURL = strings.TrimRight(r.Endpoints.UbuntuBaseURL, "/") + "/" + cve
			res.Severity = NormalizeSeverity(data.Priority)
			res.CVSS = data.CVSS3

			type pkgState struct {
				name, status, fixVer string
			}
			var relNames, otherNames []string
			var codenamePkgs []pkgState
			for _, p := range data.Packages {
				hasRel := false
				for _, st := range p.Statuses {
					if st.ReleaseCodename == osInfo.Codename {
						hasRel = true
						codenamePkgs = append(codenamePkgs, pkgState{
							name:   p.Name,
							status: st.Status,
							fixVer: strings.TrimSpace(st.Description),
						})
					}
				}
				if p.Name != "" {
					if hasRel {
						relNames = appendUnique(relNames, p.Name)
					} else if !containsStr(relNames, p.Name) {
						otherNames = appendUnique(otherNames, p.Name)
					}
				}
			}

			allNames := append([]string{}, relNames...)
			for _, n := range otherNames {
				allNames = appendUnique(allNames, n)
			}

			var titleFull, titleShort string
			if len(allNames) > 0 {
				titleFull = strings.Join(allNames, ", ") + " vulnerability"
				if len(allNames) > 3 {
					titleShort = fmt.Sprintf("%s 외 %d개 패키지 vulnerability", strings.Join(allNames[:3], ", "), len(allNames)-3)
				} else {
					titleShort = titleFull
				}
			} else if desc := firstLine(data.Description); desc != "" {
				titleFull = truncateRunes(desc, 60)
				titleShort = titleFull
			} else {
				titleFull = "CVE 보안 취약점"
				titleShort = titleFull
			}

			if len(data.NoticesIDs) > 0 {
				titleFull += " (" + strings.Join(data.NoticesIDs, ", ") + ")"
				if len(data.NoticesIDs) > 3 {
					titleShort += fmt.Sprintf(" (%s 외 %d건)", strings.Join(data.NoticesIDs[:3], ", "), len(data.NoticesIDs)-3)
				} else {
					titleShort += " (" + strings.Join(data.NoticesIDs, ", ") + ")"
				}
			}
			res.TitleShort = titleShort
			res.TitleFull = titleFull

			if len(codenamePkgs) > 0 {
				hasInstalled := false
				for _, cp := range codenamePkgs {
					if instVer, ok := sysenv.IsDpkgInstalled(ctx, r.Runner, cp.name, dmap); ok {
						hasInstalled = true
						res.Package = cp.name
						res.InstalledVersion = instVer
						res.FixedVersion = cp.fixVer
						switch cp.status {
						case "released":
							if cp.fixVer != "" && version.CompareGE("dpkg", instVer, cp.fixVer) {
								res.Status = StatusResolved
								res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
							} else {
								res.Status = StatusActionRequired
								res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
							}
						case "not-affected", "DNE", "ignored":
							res.Status = StatusNotAffected
							res.StatusText = "해당 없음 (Not Affected)"
						case "needed", "pending", "deferred":
							res.Status = StatusPendingVendor
							res.StatusText = "업데이트 대기중 (Pending/Needed - 패치 미배포)"
						}
						break
					}
				}
				if !hasInstalled {
					res.Package = codenamePkgs[0].name
					firstStatus := codenamePkgs[0].status
					res.Status = StatusNotAffected
					if firstStatus == "not-affected" || firstStatus == "DNE" || firstStatus == "ignored" {
						res.StatusText = "해당 없음 (Not Affected - 본 릴리즈 미영향)"
					} else {
						res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
					}
				}
			} else {
				res.Status = StatusNotAffected
				res.StatusText = "해당 없음 (Not Affected - 본 릴리즈 미영향)"
			}
			resolved = true
			res.Sources = appendUnique(res.Sources, "Canonical 보안 API")
		} else {
			res.Sources = appendUnique(res.Sources, "Canonical 보안 API (실패)")
		}
	}

	// [Ubuntu Pro 폴백]
	if !resolved && osInfo.OSType == "debian" && online && sysenv.HasCommand(r.Runner, "pro") {
		r.resolveViaUbuntuPro(ctx, cve, res)
		resolved = true
	}

	if !resolved && osInfo.OSType == "debian" && online {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (API 조회 실패)"
	}
	if !online && (osInfo.OSType == "debian" || osInfo.OSType == "arch" || osInfo.OSType == "alpine") {
		res.Sources = appendUnique(res.Sources, "오프라인 모드 (원격 조회 생략, 로컬 체인지로그 점검)")
	}

	// [RHEL/Rocky/Alma]
	if !resolved && osInfo.OSType == "rhel" && sysenv.HasCommand(r.Runner, "dnf") {
		dnfOut := r.runDNFUpdateinfo(ctx, []string{"info", "--all", "--cve", cve}, online)
		if parseDNFUpdateinfo(dnfOut, cve, res) {
			resolved = true
		} else {
			res.Status = StatusNotAffected
			res.StatusText = "해당 없음 (Not Affected - 관련 권고 없음)"
		}
		if online {
			res.Sources = appendUnique(res.Sources, "DNF updateinfo")
		} else {
			res.Sources = appendUnique(res.Sources, "DNF 로컬 캐시 (-C)")
		}
	}

	// [openSUSE / SLES]
	if !resolved && osInfo.OSType == "suse" && sysenv.HasCommand(r.Runner, "zypper") {
		r.resolveCVEViaZypper(ctx, cve, online, res)
		resolved = true
	}

	// [Arch Linux]
	if !resolved && osInfo.OSType == "arch" {
		r.resolveCVEViaArch(ctx, cve, online, res)
		resolved = true
	}

	// [Alpine Linux]
	if !resolved && osInfo.OSType == "alpine" && online {
		r.resolveCVEViaAlpine(ctx, cve, osInfo, res)
	}
}

// --- 2) Ubuntu USN 분석 ---

type ubuntuNoticeResponse struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	CVEsIDs         []string `json:"cves_ids"`
	ReleasePackages map[string][]struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		IsSource bool   `json:"is_source"`
	} `json:"release_packages"`
}

func (r *Resolver) resolveUSN(ctx context.Context, usn string, osInfo sysenv.OSInfo, online bool, dmap *sysenv.DpkgPackageMap, res *Result) {
	resolved := false
	res.ReferenceURL = strings.TrimRight(r.Endpoints.UbuntuBaseURL, "/") + "/notices/" + usn

	if online {
		var data ubuntuNoticeResponse
		apiURL := strings.TrimRight(r.Endpoints.UbuntuBaseURL, "/") + "/notices/" + usn + ".json"
		code := r.fetchJSON(ctx, apiURL, 8*time.Second, 1, &data)
		if code == http.StatusOK {
			if t := strings.TrimSpace(data.Title); t != "" {
				res.TitleShort = t
				res.TitleFull = t
			}
			for _, c := range data.CVEsIDs {
				if strings.TrimSpace(c) != "" {
					res.CVEs = appendUnique(res.CVEs, strings.TrimSpace(c))
				}
			}
			relPkgs := data.ReleasePackages[osInfo.Codename]
			type srcPair struct{ name, fixVer string }
			var srcPkgs []srcPair
			for _, p := range relPkgs {
				if p.IsSource && p.Name != "" {
					srcPkgs = append(srcPkgs, srcPair{name: p.Name, fixVer: p.Version})
				}
			}
			if len(srcPkgs) > 0 {
				hasInstalled := false
				for _, sp := range srcPkgs {
					if instVer, ok := sysenv.IsDpkgInstalled(ctx, r.Runner, sp.name, dmap); ok {
						hasInstalled = true
						res.Package = sp.name
						res.InstalledVersion = instVer
						res.FixedVersion = sp.fixVer
						if version.CompareGE("dpkg", instVer, sp.fixVer) {
							res.Status = StatusResolved
							res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
						} else {
							res.Status = StatusActionRequired
							res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
						}
						break
					}
				}
				if !hasInstalled {
					res.Package = srcPkgs[0].name
					res.FixedVersion = srcPkgs[0].fixVer
					res.Status = StatusNotAffected
					res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
				}
			} else {
				res.Status = StatusNotAffected
				res.StatusText = "해당 없음 (Not Affected - 본 릴리즈 미영향)"
			}
			resolved = true
			res.Sources = appendUnique(res.Sources, "Canonical 보안 API")
		} else {
			res.Sources = appendUnique(res.Sources, "Canonical 보안 API (실패)")
		}
	}

	if !resolved && online && sysenv.HasCommand(r.Runner, "pro") {
		r.resolveViaUbuntuPro(ctx, usn, res)
	}
	if !online {
		res.Sources = appendUnique(res.Sources, "오프라인 모드 (원격 조회 생략, 로컬 체인지로그 점검)")
	}
}

func (r *Resolver) resolveViaUbuntuPro(ctx context.Context, target string, res *Result) {
	proRes := r.Runner.Run(ctx, 15*time.Second, nil, "pro", "fix", "--dry-run", target)
	proOut := proRes.Stdout + "\n" + proRes.Stderr

	titleRe := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:\s*(.+)$`)
	if m := titleRe.FindStringSubmatch(proOut); len(m) > 1 {
		parsed := strings.TrimSpace(m[1])
		res.TitleShort = parsed
		res.TitleFull = parsed
	}
	switch {
	case strings.Contains(proOut, "is resolved"):
		res.Status = StatusResolved
		res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
		res.Sources = appendUnique(res.Sources, "Ubuntu Pro CLI 폴백")
	case strings.Contains(proOut, "A fix is available"):
		res.Status = StatusActionRequired
		res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
		res.Sources = appendUnique(res.Sources, "Ubuntu Pro CLI 폴백")
	case strings.Contains(proOut, "is not affected"):
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected)"
		res.Sources = appendUnique(res.Sources, "Ubuntu Pro CLI 폴백")
	default:
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (API 조회 실패)"
		res.Sources = appendUnique(res.Sources, "Ubuntu Pro CLI 폴백 (실패)")
	}
	if m := proPkgRe.FindStringSubmatch(proOut); len(m) > 1 {
		res.Package = strings.TrimSpace(m[1])
	}
	for _, c := range cveRe.FindAllString(proOut, -1) {
		res.CVEs = appendUnique(res.CVEs, c)
	}
	sort.Strings(res.CVEs)
}

// --- 3) Debian Security Tracker (DSA/DLA/CVE) ---

type debianTrackerIssue struct {
	Description string `json:"description"`
	DebianBug   int    `json:"debianbug"`
	Releases    map[string]struct {
		Status       string `json:"status"`
		FixedVersion string `json:"fixed_version"`
		Urgency      string `json:"urgency"`
	} `json:"releases"`
}

func (r *Resolver) loadDebianTracker(ctx context.Context) map[string]map[string]debianTrackerIssue {
	r.mu.Lock()
	if r.debianLoaded || r.debianLoadFailed {
		db := r.debianTrackerDB
		r.mu.Unlock()
		return db
	}
	r.mu.Unlock()

	var parsed map[string]map[string]debianTrackerIssue
	code := r.fetchJSON(ctx, r.Endpoints.DebianTrackerURL, 20*time.Second, 1, &parsed)

	r.mu.Lock()
	defer r.mu.Unlock()
	if code == http.StatusOK && len(parsed) > 0 {
		r.debianTrackerDB = parsed
		r.debianLoaded = true
		return r.debianTrackerDB
	}
	r.debianLoadFailed = true
	return nil
}

func (r *Resolver) resolveCVEViaDebianTracker(ctx context.Context, cve string, osInfo sysenv.OSInfo, dmap *sysenv.DpkgPackageMap, res *Result) bool {
	db := r.loadDebianTracker(ctx)
	if db == nil {
		res.Sources = appendUnique(res.Sources, "Debian Security Tracker (실패)")
		return false
	}

	type hit struct {
		pkg     string
		issue   debianTrackerIssue
		relStat string
		fixVer  string
		urgency string
	}
	var hits []hit
	for pkg, issues := range db {
		iss, ok := issues[cve]
		if !ok {
			continue
		}
		rel, hasRel := iss.Releases[osInfo.Codename]
		if hasRel {
			hits = append(hits, hit{pkg: pkg, issue: iss, relStat: rel.Status, fixVer: rel.FixedVersion, urgency: rel.Urgency})
		} else {
			hits = append(hits, hit{pkg: pkg, issue: iss})
		}
	}
	if len(hits) == 0 {
		return false
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].pkg < hits[j].pkg })

	res.ReferenceURL = "https://security-tracker.debian.org/tracker/" + cve
	res.Sources = appendUnique(res.Sources, "Debian Security Tracker")
	desc := firstLine(hits[0].issue.Description)
	if desc != "" {
		res.TitleFull = fmt.Sprintf("%s - %s", hits[0].pkg, desc)
		res.TitleShort = truncateRunes(res.TitleFull, 120)
	} else {
		res.TitleFull = hits[0].pkg + " vulnerability"
		res.TitleShort = res.TitleFull
	}

	hasInstalled := false
	for _, h := range hits {
		if h.urgency != "" && res.Severity == SeverityUnknown {
			res.Severity = NormalizeSeverity(h.urgency)
		}
		if instVer, ok := sysenv.IsDpkgInstalled(ctx, r.Runner, h.pkg, dmap); ok {
			hasInstalled = true
			res.Package = h.pkg
			res.InstalledVersion = instVer
			res.FixedVersion = h.fixVer
			switch h.relStat {
			case "resolved":
				if h.fixVer == "" || h.fixVer == "0" || version.CompareGE("dpkg", instVer, h.fixVer) {
					res.Status = StatusResolved
					res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
				} else {
					res.Status = StatusActionRequired
					res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
				}
			case "open":
				res.Status = StatusPendingVendor
				res.StatusText = "업데이트 대기중 (Open - 패치 미배포)"
			case "":
				res.Status = StatusNotAffected
				res.StatusText = "해당 없음 (Not Affected - 본 릴리즈 미영향)"
			default:
				res.Status = StatusCheckRequired
				res.StatusText = "확인 필요 (" + h.relStat + ")"
			}
			break
		}
	}
	if !hasInstalled {
		res.Package = hits[0].pkg
		res.FixedVersion = hits[0].fixVer
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
	}
	return true
}

func (r *Resolver) resolveDebianAdvisory(ctx context.Context, id string, osInfo sysenv.OSInfo, online bool, dmap *sysenv.DpkgPackageMap, res *Result) {
	res.ReferenceURL = "https://security-tracker.debian.org/tracker/" + id
	if !online {
		res.Sources = appendUnique(res.Sources, "오프라인 모드 (원격 조회 생략, 로컬 체인지로그 점검)")
		return
	}
	db := r.loadDebianTracker(ctx)
	if db == nil {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (Debian Security Tracker 조회 실패)"
		res.Sources = appendUnique(res.Sources, "Debian Security Tracker (실패)")
		return
	}

	var matchedPkg, fixVer, relStat, urgency, desc string
	var cves []string
	for pkg, issues := range db {
		if iss, ok := issues[id]; ok {
			matchedPkg = pkg
			desc = firstLine(iss.Description)
			if rel, ok := iss.Releases[osInfo.Codename]; ok {
				relStat = rel.Status
				fixVer = rel.FixedVersion
				urgency = rel.Urgency
			}
			// 동일 설명/릴리즈 고정 버전에서 연관 CVE 스캔
			for cveID, cIss := range issues {
				if cveExactRe.MatchString(cveID) {
					if rel, ok := cIss.Releases[osInfo.Codename]; ok && fixVer != "" && rel.FixedVersion == fixVer {
						cves = appendUnique(cves, cveID)
					}
				}
			}
			break
		}
	}

	if matchedPkg == "" {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - Debian 트래커 미매칭)"
		res.Sources = appendUnique(res.Sources, "Debian Security Tracker")
		return
	}

	sort.Strings(cves)
	res.CVEs = cves
	res.Package = matchedPkg
	res.FixedVersion = fixVer
	res.Severity = NormalizeSeverity(urgency)
	if desc != "" {
		res.TitleFull = fmt.Sprintf("%s - %s", matchedPkg, desc)
		res.TitleShort = truncateRunes(res.TitleFull, 120)
	} else {
		res.TitleFull = fmt.Sprintf("%s security update (%s)", matchedPkg, id)
		res.TitleShort = res.TitleFull
	}
	res.Sources = appendUnique(res.Sources, "Debian Security Tracker")

	if instVer, ok := sysenv.IsDpkgInstalled(ctx, r.Runner, matchedPkg, dmap); ok {
		res.InstalledVersion = instVer
		if relStat == "resolved" && fixVer != "" {
			if version.CompareGE("dpkg", instVer, fixVer) {
				res.Status = StatusResolved
				res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
			} else {
				res.Status = StatusActionRequired
				res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
			}
		} else if relStat == "" {
			res.Status = StatusNotAffected
			res.StatusText = "해당 없음 (Not Affected - 본 릴리즈 미영향)"
		} else {
			res.Status = StatusPendingVendor
			res.StatusText = "업데이트 대기중 (Open - 패치 미배포)"
		}
	} else {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
	}
}

// --- 4) RHEL / Rocky / Alma / Fedora (DNF) ---

func (r *Resolver) runDNFUpdateinfo(ctx context.Context, subArgs []string, online bool) string {
	env := map[string]string{"LC_ALL": "C"}
	if !online {
		args := append([]string{"-C", "--setopt=skip_if_unavailable=True", "updateinfo"}, subArgs...)
		return r.Runner.Run(ctx, 20*time.Second, env, "dnf", args...).Stdout
	}
	args := append([]string{"--setopt=timeout=5", "--setopt=retries=1", "--setopt=skip_if_unavailable=True", "updateinfo"}, subArgs...)
	res := r.Runner.Run(ctx, 20*time.Second, env, "dnf", args...)
	out := res.Stdout
	if res.ExitCode != 0 || (!strings.Contains(out, "Update ID:") && !strings.Contains(out, "Title:") && !strings.Contains(out, "===")) {
		cacheArgs := append([]string{"-C", "--setopt=skip_if_unavailable=True", "updateinfo"}, subArgs...)
		cacheRes := r.Runner.Run(ctx, 20*time.Second, env, "dnf", cacheArgs...)
		if strings.Contains(cacheRes.Stdout, "Update ID:") || strings.Contains(cacheRes.Stdout, "Title:") || strings.Contains(cacheRes.Stdout, "===") {
			out = cacheRes.Stdout
		}
	}
	return out
}

func parseDNFUpdateinfo(dnfOut, targetID string, res *Result) bool {
	if !strings.Contains(dnfOut, targetID) {
		return false
	}
	var updateID, titleField, bannerTitle string
	lines := strings.Split(dnfOut, "\n")
	for i, line := range lines {
		if updateID == "" {
			if m := dnfUpdateIDRe.FindStringSubmatch(line); len(m) > 1 {
				updateID = strings.TrimSpace(m[1])
			}
		}
		if titleField == "" {
			if m := dnfTitleRe.FindStringSubmatch(line); len(m) > 1 {
				titleField = strings.TrimSpace(m[1])
			}
		}
		if res.Severity == SeverityUnknown {
			if m := dnfSeverityRe.FindStringSubmatch(line); len(m) > 1 {
				res.Severity = NormalizeSeverity(m[1])
			}
		}
		if bannerTitle == "" && dnfBannerSepRe.MatchString(strings.TrimSpace(line)) && i+1 < len(lines) {
			nxt := strings.TrimSpace(lines[i+1])
			if nxt != "" && !dnfBannerSepRe.MatchString(nxt) {
				bannerTitle = nxt
			}
		}
	}

	resolvedTitle := titleField
	if resolvedTitle == "" {
		resolvedTitle = bannerTitle
	}
	if resolvedTitle != "" && updateID != "" {
		res.TitleFull = fmt.Sprintf("%s (%s)", resolvedTitle, updateID)
		res.TitleShort = res.TitleFull
	} else if resolvedTitle != "" {
		res.TitleFull = resolvedTitle
		res.TitleShort = resolvedTitle
	}

	if m := dnfInstalledRe.FindStringSubmatch(dnfOut); len(m) > 1 {
		if strings.EqualFold(m[1], "true") {
			res.Status = StatusResolved
			res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
		} else {
			res.Status = StatusActionRequired
			res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
		}
	} else {
		res.Status = StatusActionRequired
		res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
	}

	if m := dnfPkgLineRe.FindStringSubmatch(dnfOut); len(m) > 1 {
		res.Package = strings.TrimSpace(m[1])
	} else if bannerTitle != "" {
		if bm := dnfBannerPkgRe.FindStringSubmatch(bannerTitle); len(bm) > 1 {
			res.Package = bm[1]
		}
	}
	return true
}

func (r *Resolver) resolveRHSA(ctx context.Context, id string, online bool, res *Result) {
	if strings.HasPrefix(id, "RHSA-") {
		res.ReferenceURL = "https://access.redhat.com/errata/" + id
	}
	if !sysenv.HasCommand(r.Runner, "dnf") {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (dnf 명령어 미설치)"
		return
	}
	dnfOut := r.runDNFUpdateinfo(ctx, []string{"info", "--all", "--advisory", id}, online)
	if !parseDNFUpdateinfo(dnfOut, id, res) {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 관련 권고 없음)"
	}
	if m := dnfCVEBlockRe.FindString(dnfOut); m != "" {
		for _, c := range cveRe.FindAllString(m, -1) {
			res.CVEs = appendUnique(res.CVEs, c)
		}
		sort.Strings(res.CVEs)
	}
	if online {
		res.Sources = appendUnique(res.Sources, "DNF updateinfo")
	} else {
		res.Sources = appendUnique(res.Sources, "DNF 로컬 캐시 (-C)")
	}
}

// --- 5) openSUSE / SLES (Zypper) ---

func (r *Resolver) resolveSUSE(ctx context.Context, id string, online bool, res *Result) {
	if !sysenv.HasCommand(r.Runner, "zypper") {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (zypper 명령어 미설치)"
		return
	}
	args := make([]string, 0, 4)
	if !online {
		args = append(args, "--no-refresh")
	}
	args = append(args, "patch-info", id)
	zyp := r.Runner.Run(ctx, 20*time.Second, map[string]string{"LC_ALL": "C"}, "zypper", args...)
	parseZypperPatchInfo(zyp.Stdout, res)
	if online {
		res.Sources = appendUnique(res.Sources, "Zypper patch-info")
	} else {
		res.Sources = appendUnique(res.Sources, "Zypper 로컬 캐시 (--no-refresh)")
	}
}

func (r *Resolver) resolveCVEViaZypper(ctx context.Context, cve string, online bool, res *Result) {
	args := make([]string, 0, 6)
	if !online {
		args = append(args, "--no-refresh")
	}
	args = append(args, "list-patches", "--all", "--cve="+cve)
	zyp := r.Runner.Run(ctx, 20*time.Second, map[string]string{"LC_ALL": "C"}, "zypper", args...)
	out := zyp.Stdout
	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "| needed"):
		res.Status = StatusActionRequired
		res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
	case strings.Contains(lower, "| applied") || strings.Contains(lower, "| installed"):
		res.Status = StatusResolved
		res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
	case strings.Contains(lower, "| not needed"):
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected)"
	default:
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 관련 권고 없음)"
	}
	if online {
		res.Sources = appendUnique(res.Sources, "Zypper list-patches")
	} else {
		res.Sources = appendUnique(res.Sources, "Zypper 로컬 캐시 (--no-refresh)")
	}
}

func parseZypperPatchInfo(out string, res *Result) {
	for _, c := range cveRe.FindAllString(out, -1) {
		res.CVEs = appendUnique(res.CVEs, c)
	}
	sort.Strings(res.CVEs)

	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "summary":
			if val != "" {
				res.TitleFull = val
				res.TitleShort = truncateRunes(val, 120)
			}
		case "severity":
			res.Severity = NormalizeSeverity(val)
		case "status":
			lv := strings.ToLower(val)
			switch {
			case strings.Contains(lv, "applied") || strings.Contains(lv, "installed"):
				res.Status = StatusResolved
				res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
			case strings.Contains(lv, "needed") && !strings.Contains(lv, "not needed"):
				res.Status = StatusActionRequired
				res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
			case strings.Contains(lv, "not needed"):
				res.Status = StatusNotAffected
				res.StatusText = "해당 없음 (Not Affected)"
			}
		}
	}
}

// --- 6) Arch Linux (Arch Security Tracker & arch-audit) ---

type archSecurityResponse struct {
	Name        string   `json:"name"`
	Packages    []string `json:"packages"`
	Advisories  []string `json:"advisories"`
	Groups      []string `json:"groups"`
	Issues      []string `json:"issues"`
	Type        string   `json:"type"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Fixed       string   `json:"fixed"`
	Description string   `json:"description"`
}

func (r *Resolver) resolveCVEViaArch(ctx context.Context, cve string, online bool, res *Result) {
	resolved := false
	if online {
		var data archSecurityResponse
		apiURL := strings.TrimRight(r.Endpoints.ArchBaseURL, "/") + "/" + cve + ".json"
		code := r.fetchJSON(ctx, apiURL, 8*time.Second, 1, &data)
		res.ReferenceURL = strings.TrimRight(r.Endpoints.ArchBaseURL, "/") + "/" + cve
		if code == http.StatusNotFound {
			res.Status = StatusNotAffected
			res.StatusText = "해당 없음 (Not Affected - Arch 트래커 미등록)"
			res.Sources = appendUnique(res.Sources, "Arch Security Tracker")
			resolved = true
		} else if code == http.StatusOK {
			r.applyArchData(ctx, &data, res)
			res.Sources = appendUnique(res.Sources, "Arch Security Tracker")
			resolved = true
		} else {
			res.Sources = appendUnique(res.Sources, "Arch Security Tracker (실패)")
		}
	}

	if !resolved && online && sysenv.HasCommand(r.Runner, "arch-audit") {
		aa := r.Runner.Run(ctx, 15*time.Second, nil, "arch-audit", "-f", "%n|%c|%t")
		lowerCVE := strings.ToLower(cve)
		for _, ln := range strings.Split(aa.Stdout, "\n") {
			if strings.Contains(strings.ToLower(ln), lowerCVE) {
				parts := strings.Split(ln, "|")
				if len(parts) > 0 {
					res.Package = strings.TrimSpace(parts[0])
				}
				res.Status = StatusActionRequired
				res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
				res.Sources = appendUnique(res.Sources, "arch-audit")
				resolved = true
				break
			}
		}
		if !resolved {
			res.Status = StatusCheckRequired
			res.StatusText = "확인 필요 (API 조회 실패)"
			res.Sources = appendUnique(res.Sources, "arch-audit (미매칭)")
		}
	}
}

func (r *Resolver) resolveArchAdvisory(ctx context.Context, id string, online bool, res *Result) {
	res.ReferenceURL = strings.TrimRight(r.Endpoints.ArchBaseURL, "/") + "/" + id
	if !online {
		res.Sources = appendUnique(res.Sources, "오프라인 모드 (원격 조회 생략)")
		return
	}
	var data archSecurityResponse
	apiURL := strings.TrimRight(r.Endpoints.ArchBaseURL, "/") + "/" + id + ".json"
	code := r.fetchJSON(ctx, apiURL, 8*time.Second, 1, &data)
	if code == http.StatusNotFound {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - Arch 트래커 미등록)"
		res.Sources = appendUnique(res.Sources, "Arch Security Tracker")
		return
	}
	if code != http.StatusOK {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (Arch Security Tracker 조회 실패)"
		res.Sources = appendUnique(res.Sources, "Arch Security Tracker (실패)")
		return
	}
	for _, iss := range data.Issues {
		if cveExactRe.MatchString(iss) {
			res.CVEs = appendUnique(res.CVEs, iss)
		}
	}
	sort.Strings(res.CVEs)
	r.applyArchData(ctx, &data, res)
	res.Sources = appendUnique(res.Sources, "Arch Security Tracker")
}

func (r *Resolver) applyArchData(ctx context.Context, data *archSecurityResponse, res *Result) {
	res.Severity = NormalizeSeverity(data.Severity)
	var fullParts, shortParts []string
	if len(data.Packages) > 0 {
		fullParts = append(fullParts, strings.Join(data.Packages, ", "))
		if len(data.Packages) > 3 {
			shortParts = append(shortParts, fmt.Sprintf("%s 외 %d개 패키지", strings.Join(data.Packages[:3], ", "), len(data.Packages)-3))
		} else {
			shortParts = append(shortParts, strings.Join(data.Packages, ", "))
		}
	}
	if t := strings.TrimSpace(data.Type); t != "" {
		fullParts = append(fullParts, t)
		shortParts = append(shortParts, t)
	} else if d := firstLine(data.Description); d != "" {
		d = truncateRunes(d, 50)
		fullParts = append(fullParts, d)
		shortParts = append(shortParts, d)
	}
	titleFull := "Arch Security Issue"
	titleShort := titleFull
	if len(fullParts) > 0 {
		titleFull = strings.Join(fullParts, " - ")
		titleShort = strings.Join(shortParts, " - ")
	}
	if data.Severity != "" {
		titleFull = fmt.Sprintf("[%s] %s", data.Severity, titleFull)
		titleShort = fmt.Sprintf("[%s] %s", data.Severity, titleShort)
	}
	if len(data.Advisories) > 0 {
		titleFull += " (" + strings.Join(data.Advisories, ", ") + ")"
		if len(data.Advisories) > 3 {
			titleShort += fmt.Sprintf(" (%s 외 %d건)", strings.Join(data.Advisories[:3], ", "), len(data.Advisories)-3)
		} else {
			titleShort += " (" + strings.Join(data.Advisories, ", ") + ")"
		}
	}
	res.TitleFull = titleFull
	res.TitleShort = titleShort

	avgStatus := data.Status
	fixedVer := data.Fixed
	if (avgStatus == "" || fixedVer == "") && len(data.Groups) > 0 {
		var gData archSecurityResponse
		gURL := strings.TrimRight(r.Endpoints.ArchBaseURL, "/") + "/" + data.Groups[0] + ".json"
		if r.fetchJSON(ctx, gURL, 5*time.Second, 0, &gData) == http.StatusOK {
			if avgStatus == "" {
				avgStatus = gData.Status
			}
			if fixedVer == "" {
				fixedVer = gData.Fixed
			}
		}
	}

	if len(data.Packages) == 0 {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 영향 패키지 없음)"
		return
	}

	hasInstalled := false
	for _, pkg := range data.Packages {
		pInfo := sysenv.GetPackageInfo(ctx, r.Runner, pkg, "pacman")
		if pInfo.Installed {
			hasInstalled = true
			res.Package = pkg
			res.InstalledVersion = pInfo.Version
			res.FixedVersion = fixedVer
			switch {
			case avgStatus == "Not affected":
				res.Status = StatusNotAffected
				res.StatusText = "해당 없음 (Not Affected)"
			case avgStatus == "Fixed" && fixedVer != "":
				if version.CompareGE("pacman", pInfo.Version, fixedVer) {
					res.Status = StatusResolved
					res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
				} else {
					res.Status = StatusActionRequired
					res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
				}
			default:
				res.Status = StatusPendingVendor
				res.StatusText = "업데이트 대기중 (Vulnerable - 패치 미배포)"
			}
			break
		}
	}
	if !hasInstalled {
		res.Package = data.Packages[0]
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
	}
}

// --- 7) Alpine Linux (Secfixes JSON) ---

type alpineSecDBResponse struct {
	Packages []struct {
		Pkg struct {
			Name     string              `json:"name"`
			Secfixes map[string][]string `json:"secfixes"`
		} `json:"pkg"`
	} `json:"packages"`
}

func (r *Resolver) loadAlpineSecDB(ctx context.Context, osInfo sysenv.OSInfo) map[string]map[string][]string {
	r.mu.Lock()
	if r.alpineLoaded || r.alpineLoadFailed {
		db := r.alpineSecDB
		r.mu.Unlock()
		return db
	}
	r.mu.Unlock()

	branch := "v3.20"
	if parts := strings.Split(osInfo.VersionID, "."); len(parts) >= 2 {
		branch = "v" + parts[0] + "." + parts[1]
	}

	merged := make(map[string]map[string][]string)
	loadedAny := false
	for _, repo := range []string{"main", "community"} {
		var resp alpineSecDBResponse
		u := fmt.Sprintf("%s/%s/%s.json", strings.TrimRight(r.Endpoints.AlpineSecfixesBase, "/"), branch, repo)
		if r.fetchJSON(ctx, u, 10*time.Second, 1, &resp) == http.StatusOK {
			loadedAny = true
			for _, item := range resp.Packages {
				if item.Pkg.Name == "" {
					continue
				}
				if merged[item.Pkg.Name] == nil {
					merged[item.Pkg.Name] = make(map[string][]string)
				}
				for fixVer, cves := range item.Pkg.Secfixes {
					merged[item.Pkg.Name][fixVer] = append(merged[item.Pkg.Name][fixVer], cves...)
				}
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if loadedAny {
		r.alpineSecDB = merged
		r.alpineLoaded = true
		return r.alpineSecDB
	}
	r.alpineLoadFailed = true
	return nil
}

func (r *Resolver) resolveCVEViaAlpine(ctx context.Context, cve string, osInfo sysenv.OSInfo, res *Result) {
	db := r.loadAlpineSecDB(ctx, osInfo)
	if db == nil {
		res.Sources = appendUnique(res.Sources, "Alpine Secfixes (실패)")
		return
	}
	res.Sources = appendUnique(res.Sources, "Alpine Secfixes")
	var matchedPkg, fixedVer string
	for pkg, verMap := range db {
		for fv, cves := range verMap {
			for _, c := range cves {
				if strings.EqualFold(strings.TrimSpace(c), cve) {
					matchedPkg = pkg
					fixedVer = fv
					break
				}
			}
			if matchedPkg != "" {
				break
			}
		}
		if matchedPkg != "" {
			break
		}
	}
	if matchedPkg == "" {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - Alpine Secfixes 미등록)"
		return
	}
	res.Package = matchedPkg
	res.FixedVersion = fixedVer
	res.TitleFull = fmt.Sprintf("%s Alpine Secfixes (%s)", matchedPkg, cve)
	res.TitleShort = res.TitleFull
	pInfo := sysenv.GetPackageInfo(ctx, r.Runner, matchedPkg, "apk")
	if !pInfo.Installed {
		res.Status = StatusNotAffected
		res.StatusText = "해당 없음 (Not Affected - 패키지 미설치)"
		return
	}
	res.InstalledVersion = pInfo.Version
	if fixedVer != "" && version.CompareGE("apk", pInfo.Version, fixedVer) {
		res.Status = StatusResolved
		res.StatusText = "해결됨 (Resolved - 이미 패치 적용됨)"
	} else {
		res.Status = StatusActionRequired
		res.StatusText = "업데이트 가능 (Available - 패치 미적용)"
	}
}

// --- 8) macOS (Apple Security Update) ---

func (r *Resolver) resolveMacOSAdvisory(ctx context.Context, id string, online bool, res *Result) {
	res.ReferenceURL = "https://support.apple.com/en-us/" + id
	res.TitleFull = fmt.Sprintf("Apple Security Update (%s)", id)
	res.TitleShort = res.TitleFull
	if !sysenv.HasCommand(r.Runner, "softwareupdate") {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (macOS softwareupdate 미지원 환경)"
		return
	}
	args := []string{"-l"}
	if !online {
		args = append(args, "--no-scan")
	}
	su := r.Runner.Run(ctx, 20*time.Second, nil, "softwareupdate", args...)
	out := su.Stdout + "\n" + su.Stderr
	res.Sources = appendUnique(res.Sources, "macOS softwareupdate")
	if strings.Contains(strings.ToLower(out), "no new software available") {
		res.Status = StatusResolved
		res.StatusText = "해결됨 (최신 macOS 업데이트 적용됨)"
	} else {
		res.Status = StatusCheckRequired
		res.StatusText = "확인 필요 (대기 중인 macOS 업데이트 존재)"
	}
}

// --- 능동적 전체 시스템 보안 패치 자동 스캔 (--scan) ---

// ScanSystem은 현재 OS의 미적용 보안 패치 목록을 능동적으로 전수 탐지합니다 (100% Read-Only).
func (r *Resolver) ScanSystem(ctx context.Context, osInfo sysenv.OSInfo, online bool) ([]Result, error) {
	switch osInfo.PkgMgr {
	case "dpkg":
		return r.scanDebianSecurityUpdates(ctx, osInfo), nil
	case "rpm":
		return r.scanRHELSecurityUpdates(ctx, online), nil
	case "zypper":
		return r.scanZypperSecurityUpdates(ctx, online), nil
	case "pacman":
		return r.scanArchSecurityUpdates(ctx, online), nil
	case "apk":
		return r.scanAlpineUpdates(ctx), nil
	case "brew":
		return r.scanMacOSUpdates(ctx, online), nil
	default:
		return nil, fmt.Errorf("지원되지 않는 패키지 매니저입니다: %s", osInfo.PkgMgr)
	}
}

func (r *Resolver) scanDebianSecurityUpdates(ctx context.Context, osInfo sysenv.OSInfo) []Result {
	if !sysenv.HasCommand(r.Runner, "apt-get") {
		return nil
	}
	// -s (시뮬레이션) + NoLocking=true: 루트 권한 없이도 시스템 변경 전혀 없이 대기 중인 업그레이드 조회
	res := r.Runner.Run(ctx, 30*time.Second, map[string]string{"LC_ALL": "C"}, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
	var findings []Result
	seen := make(map[string]struct{})

	for _, line := range strings.Split(res.Stdout, "\n") {
		m := aptInstLine.FindStringSubmatch(strings.TrimSpace(line))
		if len(m) < 5 {
			continue
		}
		pkg, instVer, candVer, origin := m[1], m[2], m[3], m[4]
		if !strings.Contains(strings.ToLower(origin), "security") {
			continue
		}
		if _, dup := seen[pkg]; dup {
			continue
		}
		seen[pkg] = struct{}{}
		title := fmt.Sprintf("%s 보안 업데이트 가능 (%s -> %s)", pkg, instVer, candVer)
		findings = append(findings, Result{
			Advisory:         "SEC-APT-" + pkg,
			TitleShort:       title,
			TitleFull:        fmt.Sprintf("%s [%s]", title, origin),
			Status:           StatusActionRequired,
			StatusText:       "업데이트 가능 (Available - 보안 패치 미적용)",
			Severity:         SeverityHigh,
			Package:          pkg,
			InstalledVersion: instVer,
			FixedVersion:     candVer,
			Sources:          []string{"APT Security Simulation (apt-get -s)"},
			Remediation:      BuildRemediationCommand(osInfo.PkgMgr, "", pkg),
		})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Package < findings[j].Package })
	return findings
}

func (r *Resolver) scanRHELSecurityUpdates(ctx context.Context, online bool) []Result {
	if !sysenv.HasCommand(r.Runner, "dnf") {
		return nil
	}
	out := r.runDNFUpdateinfo(ctx, []string{"list", "--security", "--available"}, online)
	var findings []Result
	seen := make(map[string]struct{})
	src := "DNF updateinfo --security"
	if !online {
		src = "DNF 로컬 캐시 (-C --security)"
	}

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		advID := fields[0]
		if !rhsaExactRe.MatchString(advID) {
			continue
		}
		sev := NormalizeSeverity(fields[1])
		pkg := fields[2]
		key := advID + "|" + pkg
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		findings = append(findings, Result{
			Advisory:    advID,
			TitleShort:  fmt.Sprintf("[%s] %s security update", strings.ToUpper(string(sev)), pkg),
			TitleFull:   fmt.Sprintf("[%s] %s security update (%s)", strings.ToUpper(string(sev)), pkg, advID),
			Status:      StatusActionRequired,
			StatusText:  "업데이트 가능 (Available - 패치 미적용)",
			Severity:    sev,
			Package:     pkg,
			Sources:     []string{src},
			Remediation: BuildRemediationCommand("rpm", advID, pkg),
		})
	}
	return findings
}

type zypperXMLStream struct {
	UpdateList struct {
		Updates []struct {
			Name        string `xml:"name,attr"`
			Category    string `xml:"category,attr"`
			Severity    string `xml:"severity,attr"`
			Status      string `xml:"status,attr"`
			Summary     string `xml:"summary"`
			Description string `xml:"description"`
		} `xml:"update"`
	} `xml:"update-status>update-list"`
}

func (r *Resolver) scanZypperSecurityUpdates(ctx context.Context, online bool) []Result {
	if !sysenv.HasCommand(r.Runner, "zypper") {
		return nil
	}
	args := []string{"--xmlout"}
	if !online {
		args = append(args, "--no-refresh")
	}
	args = append(args, "list-patches", "--category", "security")
	res := r.Runner.Run(ctx, 25*time.Second, map[string]string{"LC_ALL": "C"}, "zypper", args...)
	var parsed zypperXMLStream
	if err := xml.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
		return nil
	}
	var findings []Result
	for _, u := range parsed.UpdateList.Updates {
		if strings.EqualFold(u.Status, "not needed") || strings.EqualFold(u.Status, "applied") {
			continue
		}
		cves := cveRe.FindAllString(u.Description, -1)
		sort.Strings(cves)
		findings = append(findings, Result{
			Advisory:    u.Name,
			TitleShort:  truncateRunes(u.Summary, 120),
			TitleFull:   u.Summary,
			Status:      StatusActionRequired,
			StatusText:  "업데이트 가능 (Available - 패치 미적용)",
			Severity:    NormalizeSeverity(u.Severity),
			CVEs:        dedupStrings(cves),
			Sources:     []string{"Zypper XML list-patches"},
			Remediation: BuildRemediationCommand("zypper", u.Name, ""),
		})
	}
	return findings
}

func (r *Resolver) scanArchSecurityUpdates(ctx context.Context, online bool) []Result {
	if !online || !sysenv.HasCommand(r.Runner, "arch-audit") {
		return nil
	}
	res := r.Runner.Run(ctx, 20*time.Second, nil, "arch-audit", "-f", "%n|%c|%t|%v")
	var findings []Result
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		pkg := strings.TrimSpace(parts[0])
		cves := cveRe.FindAllString(parts[1], -1)
		vtype := strings.TrimSpace(parts[2])
		fixVer := ""
		if len(parts) >= 4 {
			fixVer = strings.TrimSpace(parts[3])
		}
		advID := "ARCH-" + pkg
		if len(cves) > 0 {
			advID = cves[0]
		}
		findings = append(findings, Result{
			Advisory:     advID,
			TitleShort:   fmt.Sprintf("%s - %s", pkg, vtype),
			TitleFull:    fmt.Sprintf("%s - %s", pkg, vtype),
			Status:       StatusActionRequired,
			StatusText:   "업데이트 가능 (Available - 패치 미적용)",
			Severity:     SeverityHigh,
			Package:      pkg,
			FixedVersion: fixVer,
			CVEs:         dedupStrings(cves),
			Sources:      []string{"arch-audit"},
			Remediation:  BuildRemediationCommand("pacman", advID, pkg),
		})
	}
	return findings
}

func (r *Resolver) scanAlpineUpdates(ctx context.Context) []Result {
	if !sysenv.HasCommand(r.Runner, "apk") {
		return nil
	}
	res := r.Runner.Run(ctx, 15*time.Second, nil, "apk", "version", "-l", "<")
	var findings []Result
	for _, line := range strings.Split(res.Stdout, "\n") {
		if !strings.Contains(line, "<") {
			continue
		}
		left, right, ok := strings.Cut(line, "<")
		if !ok {
			continue
		}
		pkgVer := strings.TrimSpace(left)
		candVer := strings.TrimSpace(right)
		pkg := pkgVer
		if idx := strings.IndexByte(pkgVer, '-'); idx > 0 {
			pkg = pkgVer[:idx]
		}
		findings = append(findings, Result{
			Advisory:         "SEC-APK-" + pkg,
			TitleShort:       fmt.Sprintf("%s 업그레이드 가능 (-> %s)", pkgVer, candVer),
			TitleFull:        fmt.Sprintf("%s 업그레이드 가능 (-> %s)", pkgVer, candVer),
			Status:           StatusActionRequired,
			StatusText:       "업데이트 가능 (Available)",
			Severity:         SeverityMedium,
			Package:          pkg,
			InstalledVersion: pkgVer,
			FixedVersion:     candVer,
			Sources:          []string{"apk version -l <"},
			Remediation:      BuildRemediationCommand("apk", "", pkg),
		})
	}
	return findings
}

func (r *Resolver) scanMacOSUpdates(ctx context.Context, online bool) []Result {
	var findings []Result
	if sysenv.HasCommand(r.Runner, "softwareupdate") {
		args := []string{"-l"}
		if !online {
			args = append(args, "--no-scan")
		}
		su := r.Runner.Run(ctx, 20*time.Second, nil, "softwareupdate", args...)
		for _, line := range strings.Split(su.Stdout, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "* Label:") || strings.HasPrefix(trimmed, "* ") {
				label := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trimmed, "* Label:"), "* "))
				if label != "" {
					findings = append(findings, Result{
						Advisory:    "MACOS-" + label,
						TitleShort:  "macOS Update: " + label,
						TitleFull:   "macOS Update: " + label,
						Status:      StatusActionRequired,
						StatusText:  "업데이트 가능 (Available)",
						Severity:    SeverityHigh,
						Package:     "macOS",
						Sources:     []string{"softwareupdate -l"},
						Remediation: "sudo softwareupdate -i -a",
					})
				}
			}
		}
	}
	return findings
}

// --- 내부 유틸리티 ---

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

func truncateRunes(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func appendUnique(list []string, item string) []string {
	if item == "" || containsStr(list, item) {
		return list
	}
	return append(list, item)
}

func dedupStrings(in []string) []string {
	var out []string
	for _, s := range in {
		out = appendUnique(out, s)
	}
	return out
}
