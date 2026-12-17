// =======================================
// @author : parkjunhong77@gmail.com
// @title : TUI 워크벤치 SimulationScreen 통합 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
	"github.com/rivo/uniseg"
)

type noopRunner struct{}

func (noopRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, _ string, _ ...string) sysenv.CmdResult {
	return sysenv.CmdResult{ExitCode: 0}
}

func (noopRunner) LookPath(_ string) (string, error) { return "", nil }

func TestApp_SimulationRenderAndShortcuts(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(120, 36)

	dir := t.TempDir()
	cfgMgr := config.NewManager(filepath.Join(dir, "config.json"))
	hist := history.NewStore(filepath.Join(dir, "history"))
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:  "sim-rep-1",
			ScannedAt: time.Now().UTC(),
			Hostname:  "test-host",
			Mode:      "offline",
			OSInfo:    sysenv.OSInfo{OSDesc: "Ubuntu 24.04", PkgMgr: "dpkg"},
		},
		Findings: []audit.Finding{
			{
				Advisory:         "USN-6900-1",
				TitleShort:       "OpenSSL vuln",
				TitleFull:        "OpenSSL vulnerability",
				Status:           advisory.StatusActionRequired,
				StatusText:       "업데이트 가능",
				Severity:         advisory.SeverityHigh,
				Package:          "openssl",
				InstalledVersion: "3.0.13-0ubuntu3.1",
				FixedVersion:     "3.0.13-0ubuntu3.2",
				CVEs:             []string{"CVE-2024-5535"},
				Remediation:      "sudo apt-get install --only-upgrade openssl",
			},
		},
	}
	if err := rep.SealIntegrity(); err != nil {
		t.Fatalf("SealIntegrity: %v", err)
	}

	application, err := NewApp(Options{
		Screen:        sim,
		Engine:        audit.NewEngine(noopRunner{}, "v1.0.0-test"),
		ConfigManager: cfgMgr,
		HistoryStore:  hist,
		InitialReport: rep,
		VersionTitle:  "secaudit v1.0.0-test",
		OnlineMode:    false,
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 탭 전환 및 모달 열기/닫기 검증
	application.draw()
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, '3', tcell.ModNone))
	if application.state.ActiveTab != ui.TabNewAudit {
		t.Fatalf("expected TabNewAudit, got %v", application.state.ActiveTab)
	}
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
	if application.state.ActiveTab != ui.TabFindings {
		t.Fatalf("expected TabFindings after Esc, got %v", application.state.ActiveTab)
	}

	// 한글 2벌식 'ㅜ' -> 'n' 소견 모달 열기
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'ㅜ', tcell.ModNone))
	if application.state.Modal != ui.ModalNote {
		t.Fatalf("expected ModalNote via Hangul 'ㅜ', got %v", application.state.Modal)
	}
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'O', tcell.ModNone))
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'K', tcell.ModNone))
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if application.state.Modal != ui.ModalNone {
		t.Fatalf("expected modal closed after Enter")
	}
	if rep.Findings[0].Waiver == nil || rep.Findings[0].Waiver.AuditorNote != "OK" {
		t.Fatalf("expected AuditorNote saved as 'OK', got %+v", rep.Findings[0].Waiver)
	}

	// 한글 2벌식 'ㅂ' -> 'q' 종료 확인 모달 -> 'y' 종료 반환
	if quit := application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'ㅂ', tcell.ModNone)); quit {
		t.Fatal("expected quit modal first, not immediate quit")
	}
	if application.state.Modal != ui.ModalQuit {
		t.Fatalf("expected ModalQuit, got %v", application.state.Modal)
	}
	if quit := application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'y', tcell.ModNone)); !quit {
		t.Fatal("expected quit=true on confirm")
	}
}

func screenText(sim tcell.SimulationScreen) string {
	cells, w, h := sim.GetContents()
	var b strings.Builder
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := cells[y*w+x]
			if len(c.Runes) > 0 && c.Runes[0] != 0 {
				s := string(c.Runes)
				b.WriteString(s)
				if cw := uniseg.StringWidth(s); cw > 1 {
					x += cw - 1
				}
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func TestApp_ScanProgressViewAndCleanZeroFindings(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(120, 36)

	dir := t.TempDir()
	application, err := NewApp(Options{
		Screen:        sim,
		Engine:        audit.NewEngine(noopRunner{}, "v1.0.0-test"),
		ConfigManager: config.NewManager(filepath.Join(dir, "config.json")),
		HistoryStore:  history.NewStore(filepath.Join(dir, "history")),
		VersionTitle:  "secaudit v1.0.0-test",
		OnlineMode:    true,
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}

	// 1) 진행 중 상태 렌더링 검증: 취약점 목록 영역에 진행률·단계·실시간 로그 출력 확인
	application.state.Busy = true
	application.state.ScanProgress = buildInitialScanProgress(audit.Request{
		OSSNumbers: []string{"USN-6900-1", "CVE-2024-5535"},
		Online:     true,
		MaxWorkers: 4,
	}, time.Now().Add(-2*time.Second))
	application.applyProgressEvent(audit.ProgressEvent{
		Phase:  "detect",
		Label:  "OS 환경 감지 완료",
		Detail: "Ubuntu 24.04.5 LTS (dpkg, amd64)",
	})
	application.applyProgressEvent(audit.ProgressEvent{
		Phase:      "advisories",
		Label:      "보안 권고 2건 병렬 분석 중 (1/2 완료)",
		ItemID:     "USN-6900-1",
		ItemTitle:  "OpenSSL vulnerability",
		ItemStatus: advisory.StatusActionRequired,
		Completed:  1,
		Total:      2,
	})
	application.draw()

	txt := screenText(sim)
	for _, want := range []string{"스캔 진행 중", "50%", "USN-6900-1", "OpenSSL vulnerability", "실시간 감사 컨텍스트"} {
		if !strings.Contains(txt, want) {
			t.Errorf("expected live scan screen to contain %q", want)
		}
	}

	// 2) 0건 스캔 완료 상태 배너 검증
	cleanRep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:  "clean-1",
			ScannedAt: time.Now().UTC(),
			Hostname:  "ubuntu24044",
			Mode:      "online",
			ScanType:  "full-scan",
		},
		Packages: []sysenv.PackageInfo{{Name: "openssl", Version: "3.0.13", Installed: true}},
		Findings: []audit.Finding{},
	}
	if err := cleanRep.SealIntegrity(); err != nil {
		t.Fatalf("SealIntegrity: %v", err)
	}
	application.handleAsyncResult(asyncResultMsg{kind: "audit", report: cleanRep})
	application.draw()

	cleanTxt := screenText(sim)
	if !strings.Contains(cleanTxt, "미적용 보안 패치가 없습니다") {
		t.Fatalf("expected clean empty banner in Findings pane, got:\n%s", cleanTxt)
	}
}

func TestApp_UXFeedbackBatch1(t *testing.T) {
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(120, 30)

	dir := t.TempDir()
	application, err := NewApp(Options{
		Screen:        sim,
		Engine:        audit.NewEngine(noopRunner{}, "v1.0.1-test"),
		ConfigManager: config.NewManager(filepath.Join(dir, "config.json")),
		HistoryStore:  history.NewStore(filepath.Join(dir, "history")),
		VersionTitle:  "secaudit v1.0.1-test",
		OnlineMode:    true,
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	ctx := context.Background()

	// 1) 패널 폭 조절 (키보드 Shift+Right)
	origRatio := application.state.SplitRatio
	application.draw()
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRight, 0, tcell.ModShift))
	if application.state.SplitRatio <= origRatio {
		t.Fatalf("expected SplitRatio to increase, got %.2f (orig %.2f)", application.state.SplitRatio, origRatio)
	}

	// 2) [2] Packages A-Z 인덱스 레일 클릭 점프
	application.allPackages = []sysenv.PackageInfo{
		{Name: "apt", Version: "2.7"},
		{Name: "bash", Version: "5.2"},
		{Name: "nginx", Version: "1.24"},
		{Name: "zlib1g", Version: "1.3"},
	}
	application.rebuildFilteredPackages()
	application.switchTab(ui.TabPackages)
	application.draw()
	if len(application.hitMap.PkgIndexRows) != 4 {
		t.Fatalf("expected 4 unique alpha index entries (A,B,N,Z), got %d", len(application.hitMap.PkgIndexRows))
	}
	zRegion := application.hitMap.PkgIndexRows[3]
	application.handleMouse(ctx, tcell.NewEventMouse(zRegion.Rect.X, zRegion.Rect.Y, tcell.Button1, tcell.ModNone))
	if application.state.PkgCursor != 3 {
		t.Fatalf("expected PkgCursor=3 (zlib1g) after clicking 'Z', got %d", application.state.PkgCursor)
	}

	// 3) [3] New Audit 마우스 클릭 포커스 + 커서 표시 + 모드 토글
	application.switchTab(ui.TabNewAudit)
	application.draw()
	if len(application.hitMap.NewAuditRegions) < 5 {
		t.Fatalf("expected 5 clickable NewAuditRegions, got %d", len(application.hitMap.NewAuditRegions))
	}
	pkgInput := application.hitMap.NewAuditRegions[1]
	application.handleMouse(ctx, tcell.NewEventMouse(pkgInput.Rect.X+1, pkgInput.Rect.Y, tcell.Button1, tcell.ModNone))
	application.draw()
	if application.state.FormFocus != 1 || !application.hitMap.CursorVisible {
		t.Fatalf("expected FormFocus=1 and CursorVisible=true, got (%d, %v)", application.state.FormFocus, application.hitMap.CursorVisible)
	}
	modeToggle := application.hitMap.NewAuditRegions[2]
	beforeOnline := application.state.OnlineMode
	application.handleMouse(ctx, tcell.NewEventMouse(modeToggle.Rect.X+1, modeToggle.Rect.Y, tcell.Button1, tcell.ModNone))
	if application.state.OnlineMode == beforeOnline {
		t.Fatal("expected clicking mode toggle to flip OnlineMode")
	}

	// 4) [4] History 기준(★) 토글 해제 + Diff Sticky Header + 마우스 스크롤 상한 클램핑
	application.switchTab(ui.TabHistory)
	application.state.HistoryEntries = []history.Entry{
		{ReportID: "rep-new", ScannedAt: time.Now(), Hostname: "srv1", ScanType: "full-scan", Total: 0},
		{ReportID: "rep-old", ScannedAt: time.Now().Add(-time.Hour), Hostname: "srv1", ScanType: "full-scan", Total: 50},
	}
	application.state.HistoryCursor = 1
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'b', tcell.ModNone))
	if application.state.BaselineID != "rep-old" {
		t.Fatalf("expected BaselineID=rep-old, got %q", application.state.BaselineID)
	}
	// 같은 항목에서 [b] 재입력 시 기준 해제
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyRune, 'b', tcell.ModNone))
	if application.state.BaselineID != "" {
		t.Fatalf("expected BaselineID cleared on second [b], got %q", application.state.BaselineID)
	}

	// 50건 Diff 아이템 스크롤 상한 클램핑 및 Sticky Header 고정 검증
	diffItems := make([]audit.DiffItem, 50)
	for i := range diffItems {
		diffItems[i] = audit.DiffItem{
			Kind:     audit.DiffResolved,
			Advisory: "SEC-APT-pkg",
			Package:  "pkg",
			Title:    "resolved item",
		}
	}
	application.state.DiffResult = &audit.DiffResult{
		OldReportID:  "rep-old",
		NewReportID:  "rep-new",
		OldScannedAt: time.Now().Add(-time.Hour),
		NewScannedAt: time.Now(),
		ResolvedCnt:  50,
		Items:        diffItems,
	}
	application.draw()
	maxSc := application.hitMap.MaxDiffScroll
	if maxSc <= 0 {
		t.Fatalf("expected MaxDiffScroll > 0 for 50 items, got %d", maxSc)
	}
	rx := application.hitMap.RightPane.X + 2
	ry := application.hitMap.RightPane.Y + 5
	// 맨 아래를 넘겨 30회 연속 휠 다운
	for i := 0; i < 30; i++ {
		application.handleMouse(ctx, tcell.NewEventMouse(rx, ry, tcell.WheelDown, tcell.ModNone))
	}
	if application.state.DiffScroll != maxSc {
		t.Fatalf("expected DiffScroll clamped at %d, got %d", maxSc, application.state.DiffScroll)
	}
	// 바로 1회 휠 업 시 감쇄 없이 즉시 위로 스크롤되어야 함
	application.handleMouse(ctx, tcell.NewEventMouse(rx, ry, tcell.WheelUp, tcell.ModNone))
	if application.state.DiffScroll >= maxSc {
		t.Fatalf("expected immediate upward scroll on 1 WheelUp, still at %d (max %d)", application.state.DiffScroll, maxSc)
	}
	// 스크롤된 상태에서도 상단 Sticky Header 고정 여부 확인
	application.draw()
	diffTxt := screenText(sim)
	if !strings.Contains(diffTxt, "Old(★): rep-old") || !strings.Contains(diffTxt, "-해결:50") {
		t.Fatalf("expected sticky diff header to remain visible while scrolled")
	}

	// 5) 상단 타이틀 영역 @<hostname> 배지 (로컬 / 타 서버 보고서 / Busy 중 유지) 검증
	application.state.OSInfo.Hostname = "local-dev"
	application.state.Report = &audit.AuditReport{
		Metadata: audit.ReportMetadata{Hostname: "prod-web-01"},
	}
	application.state.Busy = true
	application.state.BusyMessage = "스캔 중"
	application.draw()
	hdrLine := strings.SplitN(screenText(sim), "\n", 2)[0]
	if !strings.Contains(hdrLine, "@local-dev→@prod-web-01") {
		t.Fatalf("expected header to show @local-dev→@prod-web-01 even while busy, got: %q", hdrLine)
	}
}
