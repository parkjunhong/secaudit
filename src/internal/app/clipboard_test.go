// =======================================
// @author : parkjunhong77@gmail.com
// @title : ssh-clip-bridge 공용 모듈 연동 TUI 클립보드 복사 통합 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package app

import (
	"bytes"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
	"github.com/parkjunhong/secaudit/src/internal/ui"
	"github.com/parkjunhong/ssh-clip-bridge/src/clipbridge"
)

func startMockClipBridgeServer(t *testing.T, reply string) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	received := make(chan string, 1)
	go func() {
		defer func() {
			if closeErr := ln.Close(); closeErr != nil {
				return
			}
		}()
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil {
				return
			}
		}()
		payload, readErr := clipbridge.ReadFrame(conn)
		if readErr == nil {
			received <- payload
		}
		if _, writeErr := conn.Write([]byte(reply)); writeErr != nil {
			return
		}
	}()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected TCPAddr, got %T", ln.Addr())
	}
	return tcpAddr.Port, received
}

func newTestAppWithBridge(t *testing.T, port int, oscOut *bytes.Buffer) *App {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatalf("screen.Init failed: %v", err)
	}
	t.Cleanup(screen.Fini)

	cfgMgr := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	a, err := NewApp(Options{
		Screen:        screen,
		ConfigManager: cfgMgr,
		BridgePort:    &port,
	})
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}
	a.oscOut = oscOut
	t.Cleanup(func() {
		if a.x11Clip != nil {
			a.x11Clip.Close()
		}
	})
	return a
}

func TestAppCopyText_SSHBridgeSuccessNoPopup(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	port, received := startMockClipBridgeServer(t, clipbridge.ResponseOK)
	var oscBuf bytes.Buffer
	a := newTestAppWithBridge(t, port, &oscBuf)

	want := "sudo dnf update --advisory=RLSA-2026:115622"
	ok := a.copyText("조치명령", want)
	if !ok {
		t.Fatalf("expected copyText to return true on verified ssh-bridge copy")
	}
	if a.state.Modal != ui.ModalNone {
		t.Fatalf("expected no modal popup on verified ssh-bridge copy, got %v", a.state.Modal)
	}
	if !strings.Contains(a.state.Toast, "ssh-bridge") {
		t.Fatalf("expected toast to report ssh-bridge, got %q", a.state.Toast)
	}
	if oscBuf.Len() != 0 {
		t.Fatalf("expected no OSC52 output on verified ssh-bridge copy, got %q", oscBuf.String())
	}
	if got := <-received; got != want {
		t.Fatalf("bridge received %q, want %q", got, want)
	}
}

func TestAppCopyText_SSHBridgeFailureOpensModalWithSetupHint(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	port, _ := startMockClipBridgeServer(t, clipbridge.ResponseErr)
	var oscBuf bytes.Buffer
	a := newTestAppWithBridge(t, port, &oscBuf)

	want := "sudo apt upgrade openssl"
	ok := a.copyText("조치명령", want)
	if ok {
		t.Fatalf("expected copyText to return false when opening fallback ModalCopy")
	}
	if a.state.Modal != ui.ModalCopy {
		t.Fatalf("expected ModalCopy on bridge failure, got %v", a.state.Modal)
	}
	if !strings.Contains(a.state.CopyModalHint, "ssh-clip-bridge setup") {
		t.Fatalf("expected CopyModalHint to contain unified ssh-clip-bridge setup guide, got %q", a.state.CopyModalHint)
	}
	if a.state.CopyModalText != want {
		t.Fatalf("CopyModalText = %q, want %q", a.state.CopyModalText, want)
	}
	if !strings.HasPrefix(oscBuf.String(), "\x1b]52;c;") || !strings.HasSuffix(oscBuf.String(), "\x07") {
		t.Fatalf("expected OSC52 fallback sequence written, got %q", oscBuf.String())
	}
}

func seedSelectionTestReport(a *App) {
	a.state.Report = &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			Hostname: "test-host",
			OSInfo:   sysenv.OSInfo{OSDesc: "Rocky Linux 10.3"},
		},
		Findings: []audit.Finding{
			{
				Advisory:         "RLSA-2026:115622",
				Package:          "openssl",
				TitleShort:       "openssl security update",
				TitleFull:        "openssl security update",
				Severity:         advisory.SeverityHigh,
				Status:           advisory.StatusActionRequired,
				StatusText:       "업데이트 가능",
				InstalledVersion: "3.0.13-1",
				FixedVersion:     "3.0.13-2",
				Remediation:      "sudo dnf update --advisory=RLSA-2026:115622",
			},
		},
	}
	a.rebuildFilteredFindings()
}

func TestAppCtrlLeftDragSelectionCopyViaBridge(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("VTE_VERSION", "7600")
	t.Setenv("TMUX", "")

	port, received := startMockClipBridgeServer(t, clipbridge.ResponseOK)
	var oscBuf bytes.Buffer
	a := newTestAppWithBridge(t, port, &oscBuf)
	a.screen.SetSize(120, 32)
	seedSelectionTestReport(a)
	a.draw()

	inner := ui.PanelContentInnerRect(a.hitMap.RightPane)
	if inner.W <= 0 || inner.H <= 0 {
		t.Fatalf("invalid right pane inner rect: %+v", inner)
	}

	// 우측 상세 패널 내부에서 Ctrl+좌클릭 드래그
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X, inner.Y, tcell.Button1, tcell.ModCtrl))
	if !a.selectingPanel || a.state.PanelSelection == nil {
		t.Fatalf("expected panel selection drag to start")
	}
	a.draw()

	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+30, inner.Y+2, tcell.Button1, tcell.ModCtrl))
	a.draw()

	// 마우스 버튼 릴리스 -> SELECTION 메뉴 오픈 + 하이라이트 유지
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+30, inner.Y+2, tcell.ButtonNone, tcell.ModNone))
	if a.state.Modal != ui.ModalSelection || a.state.SelectionMenu == nil {
		t.Fatalf("expected ModalSelection after drag release, got %v", a.state.Modal)
	}
	if a.state.PanelSelection == nil {
		t.Fatalf("expected selection highlight to remain visible while menu is open")
	}
	if !strings.Contains(a.state.SelectionMenu.Text, "RLSA-2026:115622") {
		t.Fatalf("expected selected text to include advisory ID, got %q", a.state.SelectionMenu.Text)
	}
	wantText := a.state.SelectionMenu.Text
	a.draw()

	// Enter 키로 [Enter/Y] Copy 실행 -> Mock ssh-clip-bridge 수신 및 메뉴/하이라이트 정리
	a.handleKey(t.Context(), tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if a.state.Modal != ui.ModalNone || a.state.PanelSelection != nil || a.state.SelectionMenu != nil {
		t.Fatalf("expected selection state cleared after copy")
	}
	if got := <-received; got != wantText {
		t.Fatalf("bridge received %q, want %q", got, wantText)
	}
	if !strings.Contains(a.state.Toast, "ssh-bridge") {
		t.Fatalf("expected ssh-bridge toast, got %q", a.state.Toast)
	}
}

func TestAppCtrlLeftDragSelectionCancel(t *testing.T) {
	a := newTestAppWithBridge(t, 0, &bytes.Buffer{})
	a.screen.SetSize(120, 32)
	seedSelectionTestReport(a)
	a.draw()

	inner := ui.PanelContentInnerRect(a.hitMap.RightPane)

	// 드래그 -> Esc 취소
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X, inner.Y, tcell.Button1, tcell.ModCtrl))
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+20, inner.Y, tcell.Button1, tcell.ModCtrl))
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+20, inner.Y, tcell.ButtonNone, tcell.ModNone))
	if a.state.Modal != ui.ModalSelection {
		t.Fatalf("expected ModalSelection, got %v", a.state.Modal)
	}
	a.draw()

	a.handleKey(t.Context(), tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
	if a.state.Modal != ui.ModalNone || a.state.PanelSelection != nil || a.state.SelectionMenu != nil {
		t.Fatalf("expected selection canceled on Esc")
	}

	// 드래그 -> 메뉴 바깥 클릭 취소
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X, inner.Y, tcell.Button1, tcell.ModCtrl))
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+20, inner.Y, tcell.Button1, tcell.ModCtrl))
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X+20, inner.Y, tcell.ButtonNone, tcell.ModNone))
	a.draw()

	a.handleMouse(t.Context(), tcell.NewEventMouse(0, 0, tcell.Button1, tcell.ModNone))
	if a.state.Modal != ui.ModalNone || a.state.PanelSelection != nil || a.state.SelectionMenu != nil {
		t.Fatalf("expected selection canceled on outside click")
	}

	// 단순 Ctrl+클릭(이동 없음)은 메뉴를 열지 않아야 함
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X, inner.Y, tcell.Button1, tcell.ModCtrl))
	a.handleMouse(t.Context(), tcell.NewEventMouse(inner.X, inner.Y, tcell.ButtonNone, tcell.ModNone))
	if a.state.Modal != ui.ModalNone || a.state.PanelSelection != nil {
		t.Fatalf("expected no modal on stationary Ctrl+click")
	}
}
