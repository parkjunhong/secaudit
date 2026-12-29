// =======================================
// @author : parkjunhong77@gmail.com
// @title : TUI [F4] 중앙 플랫폼 연동 및 일일 스케줄 관리 모달 통합 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/schedule"
	"github.com/parkjunhong/secaudit/src/internal/ui"
)

func TestApp_ScheduleModal_OpenEditPingAndUserRegister(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Target-ID") != "tgt_tui_01" || r.Header.Get("X-Agent-Key") != "sa_live_tui_secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/ingest/ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"target_id":"tgt_tui_01","target_name":"tui-node-01","key_id":"key_9","status":"active"}}`))
		case "/api/v1/ingest/reports":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"report_id":"tui-rep-1","target_id":"tgt_tui_01","verified_sha256":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("sim.Init: %v", err)
	}
	defer sim.Fini()
	sim.SetSize(120, 32)

	tmpDir := t.TempDir()
	agentCfgPath := filepath.Join(tmpDir, "agent.json")
	var mockCrontab string
	schedMgr := &schedule.Manager{
		Runner:   noopRunner{},
		GOOS:     "linux",
		GetEUID:  func() int { return 1000 },
		HomeDir:  func() (string, error) { return tmpDir, nil },
		CronDDir: filepath.Join(tmpDir, "cron.d"),
		ReadUserCrontab: func(context.Context) (string, error) {
			return mockCrontab, nil
		},
		WriteUserCrontab: func(_ context.Context, content string) error {
			mockCrontab = content
			return nil
		},
	}

	application, err := NewApp(Options{
		Screen:          sim,
		Engine:          audit.NewEngine(noopRunner{}, "v1.4.0-test"),
		ConfigManager:   config.NewManager(filepath.Join(tmpDir, "config.json")),
		HistoryStore:    history.NewStore(filepath.Join(tmpDir, "history")),
		VersionTitle:    "secaudit v1.4.0-test",
		AgentConfigPath: agentCfgPath,
		ScheduleManager: schedMgr,
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	application.draw()

	ctx := context.Background()
	// F4로 스케줄 관리 모달 오픈
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyF4, 0, tcell.ModNone))
	if application.state.Modal != ui.ModalSchedule || application.state.ScheduleModal == nil {
		t.Fatalf("expected ModalSchedule open, got %v", application.state.Modal)
	}

	sm := application.state.ScheduleModal
	sm.TargetID = "tgt_tui_01"
	sm.PushURL = srv.URL + "/api/v1/ingest/reports"
	sm.PushKey = "sa_live_tui_secret"
	sm.ScheduleInterval = "6h"
	sm.ScheduleAt = "04:15"
	sm.Scheduler = "cron"
	sm.UserScope = true
	application.draw()

	// Ping 버튼 실행 (field 8)
	sm.Field = 8
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	select {
	case msg := <-application.asyncCh:
		application.handleAsyncResult(msg)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for schedule_ping async result")
	}
	if sm.StatusIsErr || !strings.Contains(sm.StatusMsg, "tui-node-01") {
		t.Fatalf("expected ping success message, got err=%t msg=%q", sm.StatusIsErr, sm.StatusMsg)
	}

	// 현재 보고서 즉시 전송 버튼 실행 (field 9)
	rep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:      "tui-rep-1",
			SchemaVersion: audit.SchemaVersion,
			Hostname:      "tui-node-01",
		},
		Findings: []audit.Finding{},
	}
	if err := rep.SealIntegrity(); err != nil {
		t.Fatalf("SealIntegrity: %v", err)
	}
	application.state.Report = rep
	sm.Field = 9
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	select {
	case msg := <-application.asyncCh:
		application.handleAsyncResult(msg)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for schedule_push_current async result")
	}
	if sm.StatusIsErr || !strings.Contains(sm.StatusMsg, "현재 보고서 전송 완료") {
		t.Fatalf("expected current report push success, got err=%t msg=%q", sm.StatusIsErr, sm.StatusMsg)
	}

	// 사용자 스코프 스케줄 등록 (field 11)
	sm.Field = 11
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	if sm.StatusIsErr || !sm.Installed || !strings.Contains(mockCrontab, "*/6 * * *") {
		t.Fatalf("expected user schedule registered with 6h interval, status=%q err=%t crontab=%q", sm.StatusMsg, sm.StatusIsErr, mockCrontab)
	}
	if application.state.ScheduleBadgeText != "⏰ 6h" {
		t.Fatalf("expected header schedule badge '⏰ 6h', got %q", application.state.ScheduleBadgeText)
	}

	// Esc로 닫기
	application.handleKey(ctx, tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
	if application.state.Modal != ui.ModalNone {
		t.Fatalf("expected ModalNone after Esc, got %v", application.state.Modal)
	}
}
