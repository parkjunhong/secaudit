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
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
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
