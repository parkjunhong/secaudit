// =======================================
// @author : parkjunhong77@gmail.com
// @title : 병렬 보안 감사 오케스트레이터 및 로컬 체인지로그 2차 교차 검증 엔진
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/certcheck"
	"github.com/parkjunhong/secaudit/src/internal/changelog"
	"github.com/parkjunhong/secaudit/src/internal/compliance"
	"github.com/parkjunhong/secaudit/src/internal/containercheck"
	"github.com/parkjunhong/secaudit/src/internal/fim"
	"github.com/parkjunhong/secaudit/src/internal/lockfile"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
	"github.com/parkjunhong/secaudit/src/internal/policy"
	"github.com/parkjunhong/secaudit/src/internal/risk"
	"github.com/parkjunhong/secaudit/src/internal/runtimecheck"
	"github.com/parkjunhong/secaudit/src/internal/secretcheck"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// Request는 1회 보안 감사 실행 입력 명세입니다.
type Request struct {
	TargetPackages   []string
	OSSNumbers       []string
	ScanAll          bool
	Online           bool
	Verbose          bool
	MaxWorkers       int
	CheckRestart     bool
	DBPath           string
	DBStaleDays      int
	PolicyPath       string
	Profiles         []string
	FIMCheck         bool
	FIMBaselinePath  string
	CertDirs         []string
	SecretDirs       []string
	ScanPath         string
	CheckContainers  bool
	ScanTypeOverride string
	TargetID         string
	ScheduleMode     string
	Tags             []string
}

// ProgressEvent는 Headless CLI 스피너 또는 TUI 실시간 스캔 패널에 전달되는 진행 이벤트입니다.
type ProgressEvent struct {
	Phase      string // detect | packages | scan | advisories | cross_verify | changelog | done
	Label      string
	ItemID     string
	ItemTitle  string
	ItemStatus advisory.FindingStatus
	Detail     string
	Completed  int
	Total      int
}

// ProgressFunc는 진행 상황 알림 콜백 함수입니다.
type ProgressFunc func(ProgressEvent)

// Engine은 OS 감지, 패키지 조회, 벤더 권고 병렬 분석, 체인지로그 교차 검증 및 확장 모듈을 조율합니다.
type Engine struct {
	Runner       sysenv.CommandRunner
	Resolver     *advisory.Resolver
	ToolVersion  string
	DocRoot      string // 비어 있으면 /usr/share/doc 사용
	ProcFS       runtimecheck.ProcFS
	ComplianceFS compliance.ComplianceFS
	DefaultDBDir string
	Modules      []AuditModule
}

// NewEngine은 기본 실행기와 벤더 분석기를 연결한 Engine을 생성합니다.
func NewEngine(runner sysenv.CommandRunner, toolVersion string) *Engine {
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}
	return &Engine{
		Runner:      runner,
		Resolver:    advisory.NewResolver(runner, toolVersion),
		ToolVersion: toolVersion,
		DocRoot:     "/usr/share/doc",
	}
}

// RegisterModule은 추가 보안 점검 모듈(예: OS 컴플라이언스 모듈)을 등록합니다.
func (e *Engine) RegisterModule(mod AuditModule) {
	if mod != nil {
		e.Modules = append(e.Modules, mod)
	}
}

// Run은 요청된 조건에 따라 전체 보안 감사를 수행하고 무결성이 봉인된 AuditReport를 반환합니다.
func (e *Engine) Run(ctx context.Context, req Request, onProgress ProgressFunc) (*AuditReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	emit := func(ev ProgressEvent) {
		if onProgress != nil {
			onProgress(ev)
		}
	}

	emit(ProgressEvent{Phase: "detect", Label: "OS 환경 및 패키지 백엔드 감지 중"})
	osInfo := sysenv.DetectOS(ctx, e.Runner)
	emit(ProgressEvent{
		Phase:  "detect",
		Label:  "OS 환경 감지 완료",
		Detail: fmt.Sprintf("%s (%s, %s)", osInfo.OSDesc, osInfo.PkgMgr, osInfo.Arch),
	})

	modeStr := "online"
	if !req.Online {
		modeStr = "offline"
	}
	scanType := "targeted"
	if strings.TrimSpace(req.ScanTypeOverride) != "" {
		scanType = strings.TrimSpace(req.ScanTypeOverride)
	} else if req.ScanAll && len(req.OSSNumbers) > 0 {
		scanType = "full+targeted"
	} else if req.ScanAll {
		scanType = "full-scan"
	} else if len(req.TargetPackages) > 0 && len(req.OSSNumbers) == 0 {
		scanType = "package-only"
	}

	schedMode := strings.TrimSpace(req.ScheduleMode)
	if schedMode == "" {
		schedMode = "manual"
	}
	agentID := sysenv.CollectAgentIdentity(ctx, e.Runner, osInfo, sysenv.IdentityOptions{
		TargetID:     req.TargetID,
		ToolVersion:  e.ToolVersion,
		ScheduleMode: schedMode,
		Tags:         req.Tags,
	})

	report := &AuditReport{
		Metadata: ReportMetadata{
			ReportID:       generateReportID(),
			SchemaVersion:  SchemaVersion,
			ToolVersion:    e.ToolVersion,
			ScannedAt:      start.UTC(),
			Hostname:       osInfo.Hostname,
			OSInfo:         osInfo,
			Mode:           modeStr,
			ScanType:       scanType,
			TargetPackages: append([]string{}, req.TargetPackages...),
			OSSNumbers:     append([]string{}, req.OSSNumbers...),
			Agent:          agentID,
		},
		Findings: []Finding{},
	}

	var dmap *sysenv.DpkgPackageMap
	if osInfo.PkgMgr == "dpkg" {
		dmap = sysenv.BuildDpkgInstalledMap(ctx, e.Runner)
	}

	// 오프라인 취약점 DB 스냅샷 적재 (존재할 경우 KEV/EPSS 및 오프라인 전수 스캔에 활용)
	dbDir := strings.TrimSpace(req.DBPath)
	if dbDir == "" {
		dbDir = strings.TrimSpace(e.DefaultDBDir)
	}
	var dbStore *offlinedb.Store
	var dbSnap *offlinedb.Snapshot
	if dbDir != "" {
		dbStore = offlinedb.NewStore(dbDir)
		dbMeta := dbStore.InspectStatus(start.UTC(), req.DBStaleDays)
		if dbMeta.Available {
			report.Metadata.OfflineDB = &dbMeta
			if snap, sErr := dbStore.LoadSnapshot(); sErr == nil {
				dbSnap = snap
			}
		}
	}

	// [1단계] 패키지 설치 상태 검사
	var installedTargetPkgs []string
	if len(req.TargetPackages) > 0 {
		emit(ProgressEvent{Phase: "packages", Label: "대상 패키지 설치 상태 검사 중", Total: len(req.TargetPackages)})
		for i, pkg := range req.TargetPackages {
			info := sysenv.GetPackageInfo(ctx, e.Runner, pkg, osInfo.PkgMgr)
			report.Packages = append(report.Packages, info)
			if info.Installed {
				installedTargetPkgs = append(installedTargetPkgs, pkg)
			}
			pkgDetail := "미설치"
			if info.Installed {
				pkgDetail = "설치됨 (" + info.Version + ")"
			}
			emit(ProgressEvent{
				Phase:     "packages",
				Label:     fmt.Sprintf("패키지 조회 (%d/%d)", i+1, len(req.TargetPackages)),
				ItemID:    pkg,
				ItemTitle: pkgDetail,
				Completed: i + 1,
				Total:     len(req.TargetPackages),
			})
		}
	} else if req.ScanAll {
		emit(ProgressEvent{Phase: "packages", Label: "시스템 설치 패키지 인벤토리 수집 중"})
		if dmap != nil {
			report.Packages = append([]sysenv.PackageInfo{}, dmap.Packages...)
		} else {
			report.Packages = sysenv.ListInstalledPackages(ctx, e.Runner, osInfo.PkgMgr)
		}
		emit(ProgressEvent{
			Phase:  "packages",
			Label:  fmt.Sprintf("설치 패키지 %d개 인벤토리 수집 완료", len(report.Packages)),
			Detail: fmt.Sprintf("설치 패키지 %d개 인벤토리 수집 완료", len(report.Packages)),
		})
	}

	// [2단계 A] 능동적 전체 시스템 보안 패치 자동 스캔 (--scan)
	if req.ScanAll {
		offlineMatched := false
		if !req.Online && dbStore != nil && report.Metadata.OfflineDB != nil && report.Metadata.OfflineDB.Available && len(report.Packages) > 0 {
			emit(ProgressEvent{Phase: "scan", Label: "오프라인 취약점 DB 기반 전수 매칭 중 (" + osInfo.DistroID + ")"})
			if matches, mErr := dbStore.MatchPackages(osInfo, report.Packages); mErr == nil {
				offlineMatched = true
				for idx, m := range matches {
					sev := advisory.NormalizeSeverity(m.Severity)
					title := m.Title
					if title == "" {
						title = fmt.Sprintf("%s 보안 업데이트 필요 (%s)", m.Package, m.Advisory)
					}
					r := advisory.Result{
						Advisory:         m.Advisory,
						TitleShort:       title,
						TitleFull:        title,
						Status:           advisory.StatusActionRequired,
						StatusText:       fmt.Sprintf("조치 필요 (오프라인 DB: %s < %s)", m.InstalledVersion, m.FixedVersion),
						Severity:         sev,
						CVSS:             m.CVSS,
						Package:          m.Package,
						InstalledVersion: m.InstalledVersion,
						FixedVersion:     m.FixedVersion,
						CVEs:             append([]string{}, m.CVEs...),
						Sources:          []string{"오프라인 취약점 DB"},
						ReferenceURL:     m.ReferenceURL,
					}
					report.Findings = append(report.Findings, findingFromAdvisory(r, req.TargetPackages, false))
					if idx < 25 {
						emit(ProgressEvent{
							Phase:      "scan",
							Label:      fmt.Sprintf("오프라인 DB 매칭 정리 중 (%d/%d)", idx+1, len(matches)),
							ItemID:     r.Advisory,
							ItemTitle:  r.TitleShort,
							ItemStatus: r.Status,
							Completed:  idx + 1,
							Total:      len(matches),
						})
					}
				}
				emit(ProgressEvent{
					Phase:  "scan",
					Label:  fmt.Sprintf("오프라인 DB 전수 매칭 완료 (%d건 탐지)", len(matches)),
					Detail: fmt.Sprintf("미적용 보안 패치 %d건 탐지 (오프라인 DB)", len(matches)),
				})
			}
		}

		if !offlineMatched {
			emit(ProgressEvent{Phase: "scan", Label: "시스템 보안 패치 전체 자동 스캔 중 (" + osInfo.PkgMgr + ")"})
			scanned, err := e.Resolver.ScanSystem(ctx, osInfo, req.Online)
			if err != nil {
				return nil, fmt.Errorf("전체 보안 패치 스캔 실패: %w", err)
			}
			for idx, r := range scanned {
				report.Findings = append(report.Findings, findingFromAdvisory(r, req.TargetPackages, req.Online))
				if idx < 25 {
					emit(ProgressEvent{
						Phase:      "scan",
						Label:      fmt.Sprintf("보안 패치 스캔 결과 정리 중 (%d/%d)", idx+1, len(scanned)),
						ItemID:     r.Advisory,
						ItemTitle:  r.TitleShort,
						ItemStatus: r.Status,
						Completed:  idx + 1,
						Total:      len(scanned),
					})
				}
			}
			emit(ProgressEvent{
				Phase:  "scan",
				Label:  fmt.Sprintf("전체 보안 패치 스캔 완료 (%d건 탐지)", len(scanned)),
				Detail: fmt.Sprintf("미적용 보안 패치 %d건 탐지", len(scanned)),
			})
		}
	}

	// [2단계 B] 지정 OS 권고사항(OSS Number) 병렬 분석
	if len(req.OSSNumbers) > 0 {
		total := len(req.OSSNumbers)
		workers := req.MaxWorkers
		if workers <= 0 {
			workers = 4
		}
		if !req.Online || total == 1 {
			workers = 1
		}
		if workers > total {
			workers = total
		}

		emit(ProgressEvent{
			Phase: "advisories",
			Label: fmt.Sprintf("보안 권고 %d건 분석 중 (0/%d 완료)", total, total),
			Total: total,
		})

		results := make([]advisory.Result, total)
		if workers == 1 {
			for i, oss := range req.OSSNumbers {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				r := e.Resolver.Resolve(ctx, oss, osInfo, req.Online, dmap)
				results[i] = r
				emit(ProgressEvent{
					Phase:      "advisories",
					Label:      fmt.Sprintf("보안 권고 %d건 분석 중 (%d/%d 완료)", total, i+1, total),
					ItemID:     r.Advisory,
					ItemTitle:  r.TitleShort,
					ItemStatus: r.Status,
					Completed:  i + 1,
					Total:      total,
				})
			}
		} else {
			type job struct {
				idx int
				id  string
			}
			jobs := make(chan job, total)
			for i, oss := range req.OSSNumbers {
				jobs <- job{idx: i, id: oss}
			}
			close(jobs)

			var wg sync.WaitGroup
			var mu sync.Mutex
			doneCnt := 0

			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for j := range jobs {
						if ctx.Err() != nil {
							return
						}
						r := e.Resolver.Resolve(ctx, j.id, osInfo, req.Online, dmap)
						mu.Lock()
						results[j.idx] = r
						doneCnt++
						curDone := doneCnt
						mu.Unlock()
						emit(ProgressEvent{
							Phase:      "advisories",
							Label:      fmt.Sprintf("보안 권고 %d건 병렬 분석 중 (%d/%d 완료)", total, curDone, total),
							ItemID:     r.Advisory,
							ItemTitle:  r.TitleShort,
							ItemStatus: r.Status,
							Completed:  curDone,
							Total:      total,
						})
					}
				}()
			}
			wg.Wait()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}

		for _, r := range results {
			report.Findings = append(report.Findings, findingFromAdvisory(r, req.TargetPackages, req.Online))
		}
	}

	// 확장 모듈 실행 (향후 OS 컴플라이언스 모듈 등)
	for _, mod := range e.Modules {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		modFindings, err := mod.Run(ctx, osInfo, req.Online)
		if err == nil && len(modFindings) > 0 {
			report.Findings = append(report.Findings, modFindings...)
		}
	}

	// [2.2단계] 패치 후 미재시작 프로세스 및 커널 재부팅 필요 여부 점검 (--check-restart)
	var exposedHints map[string]struct{}
	if req.CheckRestart {
		emit(ProgressEvent{Phase: "runtime", Label: "미재시작 프로세스 및 커널 재부팅 필요 여부 점검 중"})
		rtRes := runtimecheck.Check(ctx, e.Runner, osInfo, e.ProcFS)
		report.RestartStatus = rtRes
		exposedHints = rtRes.AffectedPackagesHint()
		if rtRes.Kernel.RebootRequired {
			report.Findings = append(report.Findings, Finding{
				Module:           "runtime",
				Advisory:         "RUNTIME-KERNEL-REBOOT",
				TitleShort:       fmt.Sprintf("커널 재부팅 필요 (%s → %s)", rtRes.Kernel.Running, rtRes.Kernel.LatestInstalled),
				TitleFull:        rtRes.Kernel.Detail,
				Status:           advisory.StatusActionRequired,
				OriginalStatus:   advisory.StatusActionRequired,
				StatusText:       "재부팅 필요 (Reboot Required)",
				Severity:         advisory.SeverityHigh,
				Package:          "kernel",
				InstalledVersion: rtRes.Kernel.Running,
				FixedVersion:     rtRes.Kernel.LatestInstalled,
				Sources:          []string{"runtimecheck (uname / installed kernel)"},
				Remediation:      "계획된 점검 창에 서버를 재부팅하여 최신 보안 커널을 적용하세요.",
			})
		}
		for _, proc := range rtRes.Processes {
			id := fmt.Sprintf("RUNTIME-RESTART-%d", proc.PID)
			title := fmt.Sprintf("미재시작 프로세스 PID %d (%s)", proc.PID, proc.Comm)
			if proc.Unit != "" {
				title = fmt.Sprintf("미재시작 서비스 %s (PID %d)", proc.Unit, proc.PID)
			}
			report.Findings = append(report.Findings, Finding{
				Module:         "runtime",
				Advisory:       id,
				TitleShort:     title,
				TitleFull:      fmt.Sprintf("%s — 삭제된 매핑 %d개: %s", title, len(proc.DeletedFiles), strings.Join(proc.DeletedFiles, ", ")),
				Status:         advisory.StatusActionRequired,
				OriginalStatus: advisory.StatusActionRequired,
				StatusText:     "서비스 재시작 필요 (Restart Required)",
				Severity:       advisory.SeverityMedium,
				Package:        proc.Comm,
				Sources:        []string{"runtimecheck (/proc/<pid>/maps)"},
				Remediation:    proc.Remediation,
			})
		}
		emit(ProgressEvent{
			Phase:  "runtime",
			Label:  fmt.Sprintf("런타임 재시작 점검 완료 (재부팅=%t, 미재시작=%d)", rtRes.Kernel.RebootRequired, len(rtRes.Processes)),
			Detail: rtRes.Kernel.Detail,
		})
	}

	// [2.3단계] KISA/CIS OS 보안 컴플라이언스 점검 (--profile kisa|cis|all)
	if hasComplianceProfile(req.Profiles) {
		emit(ProgressEvent{Phase: "compliance", Label: "OS 보안 컴플라이언스(KISA/CIS) 진단 중"})
		cResults, cSum := compliance.Run(ctx, req.Profiles, e.ComplianceFS, e.Runner)
		report.ComplianceSummary = cSum
		for _, cr := range cResults {
			meta := cr.Meta
			stText := "양호 (Pass)"
			switch cr.Status {
			case advisory.StatusActionRequired:
				stText = "취약 (Fail)"
			case advisory.StatusPermissionRequired:
				stText = "권한 필요 (Permission Required)"
			}
			report.Findings = append(report.Findings, Finding{
				Module:         "compliance",
				Advisory:       meta.RuleID,
				TitleShort:     meta.Title,
				TitleFull:      fmt.Sprintf("[%s] %s — %s", formatComplianceCodes(meta), meta.Title, cr.Detail),
				Status:         cr.Status,
				OriginalStatus: cr.Status,
				StatusText:     stText,
				Severity:       meta.Severity,
				Sources:        []string{formatComplianceCodes(meta)},
				Remediation:    cr.Remediation,
				Compliance:     &meta,
			})
		}
		emit(ProgressEvent{
			Phase:  "compliance",
			Label:  fmt.Sprintf("컴플라이언스 진단 완료 (%.1f점 / %s, 미점검=%d)", cSum.OverallScore, cSum.Grade, cSum.PermissionSkipped),
			Detail: cSum.Notice,
		})
	}

	// [2.4단계] Phase 4: FIM-Lite / TLS 인증서 / 시크릿 / Lockfile / 컨테이너 진단
	if req.FIMCheck {
		emit(ProgressEvent{Phase: "fim", Label: "파일 무결성(FIM-Lite) 검증 중"})
		for _, it := range fim.VerifyPackages(ctx, e.Runner, osInfo.PkgMgr) {
			report.Findings = append(report.Findings, Finding{
				Module: "fim", Advisory: it.ID, TitleShort: it.Detail, TitleFull: it.Detail,
				Status: advisory.StatusActionRequired, OriginalStatus: advisory.StatusActionRequired,
				StatusText: "무결성 불일치", Severity: it.Severity, Package: it.Path,
				Sources: []string{"fim (package verify)"},
			})
		}
		if req.FIMBaselinePath != "" {
			if blItems, blErr := fim.CheckBaseline(req.FIMBaselinePath); blErr == nil {
				for _, it := range blItems {
					report.Findings = append(report.Findings, Finding{
						Module: "fim", Advisory: it.ID, TitleShort: it.Detail, TitleFull: it.Detail,
						Status: advisory.StatusActionRequired, OriginalStatus: advisory.StatusActionRequired,
						StatusText: "기준선 변조 감지", Severity: it.Severity, Package: it.Path,
						Sources: []string{"fim (baseline)"},
					})
				}
			}
		}
	}
	if len(req.CertDirs) > 0 {
		emit(ProgressEvent{Phase: "cert", Label: "TLS / X.509 인증서 보안 점검 중"})
		for _, is := range certcheck.ScanDirs(req.CertDirs, start.UTC()) {
			report.Findings = append(report.Findings, Finding{
				Module: "cert", Advisory: is.ID, TitleShort: is.Detail, TitleFull: is.Detail,
				Status: advisory.StatusActionRequired, OriginalStatus: advisory.StatusActionRequired,
				StatusText: "인증서 보안 조치 필요", Severity: is.Severity, Package: is.Path,
				Sources: []string{"certcheck (x509)"},
			})
		}
	}
	if len(req.SecretDirs) > 0 {
		emit(ProgressEvent{Phase: "secret", Label: "시크릿/개인키 권한 노출 점검 중 (마스킹 적용)"})
		for _, sf := range secretcheck.ScanDirs(req.SecretDirs) {
			report.Findings = append(report.Findings, Finding{
				Module: "secret", Advisory: sf.ID, TitleShort: sf.Detail, TitleFull: sf.Detail,
				Status: advisory.StatusActionRequired, OriginalStatus: advisory.StatusActionRequired,
				StatusText: "시크릿/키 노출 경고", Severity: sf.Severity, Package: sf.Path,
				Sources: []string{"secretcheck (" + sf.Rule + ")"},
			})
		}
	}
	if strings.TrimSpace(req.ScanPath) != "" {
		emit(ProgressEvent{Phase: "lockfile", Label: "애플리케이션 Lockfile 의존성 스캔 중"})
		if appPkgs, lErr := lockfile.ScanPath(req.ScanPath); lErr == nil && len(appPkgs) > 0 {
			report.Packages = append(report.Packages, appPkgs...)
		}
	}
	if req.CheckContainers || hasProfile(req.Profiles, "container") {
		emit(ProgressEvent{Phase: "container", Label: "로컬 컨테이너(Docker/Podman) 보안 설정 진단 중"})
		cIssues, rtBin := containercheck.Check(ctx, e.Runner)
		for _, ci := range cIssues {
			report.Findings = append(report.Findings, Finding{
				Module: "container", Advisory: ci.ID, TitleShort: ci.Detail, TitleFull: ci.Detail,
				Status: advisory.StatusActionRequired, OriginalStatus: advisory.StatusActionRequired,
				StatusText: "컨테이너 설정 개선 필요", Severity: ci.Severity, Package: ci.Container,
				Sources: []string{"containercheck (" + rtBin + ")"}, Remediation: ci.Remediation,
			})
		}
	}

	// [2.5단계] 원격 미확정/오프라인 항목에 대한 로컬 체인지로그 2차 교차 검증
	clCache := make(map[string]struct {
		text string
		src  string
	})
	fetchCL := func(pkg string) (string, string) {
		if cached, ok := clCache[pkg]; ok {
			return cached.text, cached.src
		}
		docRoot := e.DocRoot
		if docRoot == "" {
			docRoot = "/usr/share/doc"
		}
		txt, src := changelog.FetchWithDocRoot(ctx, e.Runner, docRoot, pkg, osInfo.PkgMgr, req.Online)
		clCache[pkg] = struct {
			text string
			src  string
		}{text: txt, src: src}
		return txt, src
	}

	candidateCLPkgs := installedTargetPkgs
	if len(candidateCLPkgs) == 0 {
		pkgSet := make(map[string]struct{})
		for _, f := range report.Findings {
			if f.Package != "" {
				pkgSet[f.Package] = struct{}{}
			}
		}
		for p := range pkgSet {
			candidateCLPkgs = append(candidateCLPkgs, p)
		}
		sort.Strings(candidateCLPkgs)
	}

	var verifyIndices []int
	for i, f := range report.Findings {
		if len(f.CVEs) == 0 {
			continue
		}
		if f.Status == advisory.StatusCheckRequired ||
			strings.Contains(f.StatusText, "관련 권고 없음") ||
			strings.Contains(f.StatusText, "패키지 미설치") ||
			strings.Contains(f.StatusText, "체인지로그 점검 필요") {
			verifyIndices = append(verifyIndices, i)
		}
	}

	if len(verifyIndices) > 0 && len(candidateCLPkgs) > 0 {
		for idx, cPkg := range candidateCLPkgs {
			emit(ProgressEvent{
				Phase:     "cross_verify",
				Label:     fmt.Sprintf("로컬 체인지로그 교차 검증 중 (%d/%d - %s)", idx+1, len(candidateCLPkgs), cPkg),
				ItemID:    cPkg,
				Completed: idx + 1,
				Total:     len(candidateCLPkgs),
			})
			fetchCL(cPkg)
		}
		for _, fi := range verifyIndices {
			f := &report.Findings[fi]
			for _, cPkg := range candidateCLPkgs {
				clTxt := clCache[cPkg].text
				if clTxt == "" {
					continue
				}
				blocks := changelog.ExtractBlocksList(clTxt, f.CVEs, osInfo.PkgMgr)
				if len(blocks) > 0 {
					f.Status = advisory.StatusResolved
					f.StatusText = "해결됨 (Resolved - 체인지로그 패치 확인됨)"
					if f.Package == "" {
						f.Package = cPkg
					}
					f.ChangelogBlocks = blocks
					srcTag := fmt.Sprintf("로컬 체인지로그 (%s)", cPkg)
					f.Sources = appendUniqueStr(f.Sources, srcTag)
					break
				}
			}
		}
	}

	// [3단계] 체인지로그 보안 패치 상세 증적 추출
	cveSet := make(map[string]struct{})
	for _, f := range report.Findings {
		if f.UnrelatedToPkg && len(req.TargetPackages) > 0 {
			continue
		}
		for _, c := range f.CVEs {
			cveSet[c] = struct{}{}
		}
	}
	var uniqueCVEs []string
	for c := range cveSet {
		uniqueCVEs = append(uniqueCVEs, c)
	}
	sort.Strings(uniqueCVEs)

	if len(uniqueCVEs) > 0 && len(candidateCLPkgs) > 0 {
		var allMatchedLower strings.Builder
		for idx, pkg := range candidateCLPkgs {
			emit(ProgressEvent{
				Phase:     "changelog",
				Label:     fmt.Sprintf("'%s' 체인지로그 블록 추출 중 (%d/%d)", pkg, idx+1, len(candidateCLPkgs)),
				ItemID:    pkg,
				Completed: idx + 1,
				Total:     len(candidateCLPkgs),
			})
			rawCL, src := fetchCL(pkg)
			if rawCL == "" {
				report.ChangelogEvidence = append(report.ChangelogEvidence, ChangelogEvidence{
					Package: pkg,
					Found:   false,
					Missing: true,
				})
				continue
			}
			blocks := changelog.ExtractBlocksList(rawCL, uniqueCVEs, osInfo.PkgMgr)
			report.ChangelogEvidence = append(report.ChangelogEvidence, ChangelogEvidence{
				Package: pkg,
				Source:  src,
				Found:   len(blocks) > 0,
				Blocks:  blocks,
			})
			for _, b := range blocks {
				allMatchedLower.WriteString(strings.ToLower(b))
				allMatchedLower.WriteByte('\n')
			}
			// 개별 Finding에도 관련 체인지로그 블록 매핑
			for i := range report.Findings {
				f := &report.Findings[i]
				if len(f.CVEs) == 0 || len(f.ChangelogBlocks) > 0 {
					continue
				}
				if f.Package == "" || packageMatches(pkg, f.Package) {
					fBlocks := changelog.ExtractBlocksList(rawCL, f.CVEs, osInfo.PkgMgr)
					if len(fBlocks) > 0 {
						f.ChangelogBlocks = fBlocks
					}
				}
			}
		}

		// 체인지로그에서 확인된 미확정 항목 최종 승격 (기존 patch-info 4단계 교차 반영 계승)
		clTextLower := allMatchedLower.String()
		if clTextLower != "" {
			for i := range report.Findings {
				f := &report.Findings[i]
				if (f.Status == advisory.StatusCheckRequired ||
					(f.Status == advisory.StatusNotAffected && (strings.Contains(f.StatusText, "관련 권고 없음") || strings.Contains(f.StatusText, "패키지 미설치")))) &&
					strings.Contains(clTextLower, strings.ToLower(f.Advisory)) {
					f.Status = advisory.StatusResolved
					f.StatusText = "해결됨 (Resolved - 체인지로그 패치 확인됨)"
				}
			}
		}
	}

	// [3.5단계] 실효 위험 점수(CVSS + CISA KEV + EPSS + 런타임 노출) 산출
	for i := range report.Findings {
		f := &report.Findings[i]
		exposed := false
		if len(exposedHints) > 0 && f.Package != "" {
			pkgLow := strings.ToLower(f.Package)
			if _, ok := exposedHints[pkgLow]; ok {
				exposed = true
			} else {
				for hint := range exposedHints {
					if hint != "" && (strings.Contains(pkgLow, hint) || strings.Contains(hint, pkgLow)) {
						exposed = true
						break
					}
				}
			}
		}
		f.Risk = risk.Evaluate(risk.Input{
			Severity:       f.Severity,
			CVSS:           f.CVSS,
			CVEs:           f.CVEs,
			Package:        f.Package,
			RuntimeExposed: exposed,
		}, dbSnap)
	}

	// [3.7단계] Policy-as-Code 평가 (--policy)
	if strings.TrimSpace(req.PolicyPath) != "" {
		pol, pErr := policy.LoadFile(req.PolicyPath)
		if pErr != nil {
			return nil, pErr
		}
		inputs := make([]policy.FindingInput, len(report.Findings))
		for i, f := range report.Findings {
			isKEV := f.Risk != nil && f.Risk.KEV
			inputs[i] = policy.FindingInput{
				Index:    i,
				Advisory: f.Advisory,
				Package:  f.Package,
				Severity: f.Severity,
				Status:   f.Status,
				CVEs:     f.CVEs,
				IsKEV:    isKEV,
			}
		}
		rebootReq := report.RestartStatus != nil && report.RestartStatus.Kernel.RebootRequired
		compScore := -1.0
		if report.ComplianceSummary != nil {
			compScore = report.ComplianceSummary.OverallScore
		}
		polRes, actions := policy.EvaluateWithScore(pol, req.PolicyPath, inputs, rebootReq, compScore, time.Now().UTC())
		for _, act := range actions {
			f := &report.Findings[act.FindingIndex]
			f.Status = act.NewStatus
			if act.Expired {
				f.StatusText = "조치 필요 (예외 승인 만료로 자동 복원)"
			} else if act.NewStatus == advisory.StatusWaived {
				f.StatusText = "예외 승인 (정책 Waiver 적용)"
			}
			if f.Waiver == nil {
				f.Waiver = &Waiver{}
			}
			f.Waiver.Reason = act.Rule.Reason
			f.Waiver.Until = act.Rule.ExpiresAt
			f.Waiver.Waived = !act.Expired && act.NewStatus == advisory.StatusWaived
			if act.Rule.Ticket != "" && f.Waiver.AuditorNote == "" {
				f.Waiver.AuditorNote = fmt.Sprintf("Policy Ticket: %s", act.Rule.Ticket)
			}
		}
		report.PolicyResult = polRes
	}

	report.Metadata.DurationMS = time.Since(start).Milliseconds()
	if err := report.SealIntegrity(); err != nil {
		return nil, fmt.Errorf("무결성 해시 생성 실패: %w", err)
	}
	emit(ProgressEvent{Phase: "done", Label: "보안 감사 완료"})
	return report, nil
}

func findingFromAdvisory(r advisory.Result, targetPkgs []string, online bool) Finding {
	sources := append([]string{}, r.Sources...)
	if len(sources) == 0 {
		if online {
			sources = []string{"기본 권고 파서"}
		} else {
			sources = []string{"오프라인 모드 (로컬 캐시/체인지로그)"}
		}
	}

	unrelated := false
	if len(targetPkgs) > 0 {
		if r.Package != "" {
			matched := false
			for _, tp := range targetPkgs {
				if packageMatches(tp, r.Package) {
					matched = true
					break
				}
			}
			if !matched {
				unrelated = true
			}
		} else if r.Status == advisory.StatusNotAffected {
			unrelated = true
		}
	}

	return Finding{
		Module:           "patch",
		Advisory:         r.Advisory,
		TitleShort:       r.TitleShort,
		TitleFull:        r.TitleFull,
		Status:           r.Status,
		OriginalStatus:   r.Status,
		StatusText:       r.StatusText,
		Severity:         r.Severity,
		CVSS:             r.CVSS,
		Package:          r.Package,
		InstalledVersion: r.InstalledVersion,
		FixedVersion:     r.FixedVersion,
		CVEs:             append([]string{}, r.CVEs...),
		Sources:          sources,
		Remediation:      r.Remediation,
		ReferenceURL:     r.ReferenceURL,
		UnrelatedToPkg:   unrelated,
	}
}

func packageMatches(a, b string) bool {
	if a == b {
		return true
	}
	return strings.HasPrefix(a, b+"-") || strings.HasPrefix(b, a+"-")
}

func appendUniqueStr(list []string, val string) []string {
	for _, s := range list {
		if s == val {
			return list
		}
	}
	return append(list, val)
}

func generateReportID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("rep-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(buf[:4]))
}

func hasComplianceProfile(profiles []string) bool {
	for _, p := range profiles {
		pl := strings.ToLower(strings.TrimSpace(p))
		if pl == "kisa" || pl == "cis" || pl == "all" || pl == "compliance" {
			return true
		}
	}
	return false
}

func hasProfile(profiles []string, target string) bool {
	for _, p := range profiles {
		pl := strings.ToLower(strings.TrimSpace(p))
		if pl == "all" || pl == strings.ToLower(target) {
			return true
		}
	}
	return false
}

func formatComplianceCodes(m compliance.RuleMeta) string {
	var parts []string
	if m.KISACode != "" {
		parts = append(parts, "KISA:"+m.KISACode)
	}
	if m.CISCode != "" {
		parts = append(parts, "CIS:"+m.CISCode)
	}
	if len(parts) == 0 {
		return string(m.Domain)
	}
	return strings.Join(parts, " ")
}
