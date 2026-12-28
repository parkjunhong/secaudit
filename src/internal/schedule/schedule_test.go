// =======================================
// @author : parkjunhong77@gmail.com
// @title : systemd/cron/launchd 스케줄러 백엔드 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package schedule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type schedMockRunner struct {
	cmds    []string
	results map[string]sysenv.CmdResult
}

func (m *schedMockRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	full := name + " " + strings.Join(args, " ")
	m.cmds = append(m.cmds, full)
	if res, ok := m.results[full]; ok {
		return res
	}
	return sysenv.CmdResult{ExitCode: 0}
}

func (m *schedMockRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

func TestSystemd_SetupStatusAndRemove(t *testing.T) {
	dir := t.TempDir()
	runner := &schedMockRunner{
		results: map[string]sysenv.CmdResult{
			"systemctl is-active secaudit-daily.timer": {ExitCode: 0, Stdout: "active\n"},
			"systemctl show secaudit-daily.timer --property=NextElapseUSecRealtime,LastTriggerUSec": {
				ExitCode: 0,
				Stdout:   "NextElapseUSecRealtime=Tue 2026-12-29 03:07:12 KST\nLastTriggerUSec=Mon 2026-12-28 03:04:11 KST\n",
			},
			"systemctl show secaudit-daily.service --property=Result": {
				ExitCode: 0,
				Stdout:   "Result=success\n",
			},
		},
	}

	mgr := &Manager{
		Runner:             runner,
		GOOS:               "linux",
		GetEUID:            func() int { return 0 },
		SystemdSystemDir:   dir,
		SystemdRuntimePath: dir,
	}

	st, err := mgr.Setup(context.Background(), Spec{
		Backend:         BackendSystemd,
		At:              "03:00",
		RandomDelayMin:  15,
		BinaryPath:      "/usr/local/bin/secaudit",
		AgentConfigPath: "/etc/secaudit/agent.json",
		TargetID:        "tgt_01",
	})
	if err != nil {
		t.Fatalf("Setup systemd failed: %v", err)
	}
	if !st.Installed || !st.Active || st.LastResult != "success" || !strings.Contains(st.NextRunAt, "2026-12-29") {
		t.Fatalf("unexpected systemd status: %+v", st)
	}

	svcRaw, err := os.ReadFile(filepath.Join(dir, systemdServiceName))
	if err != nil || !strings.Contains(string(svcRaw), "--daily --agent-config /etc/secaudit/agent.json") {
		t.Fatalf("unexpected service unit: %s (err=%v)", string(svcRaw), err)
	}
	tmrRaw, err := os.ReadFile(filepath.Join(dir, systemdTimerName))
	if err != nil || !strings.Contains(string(tmrRaw), "OnCalendar=*-*-* 03:00:00") || !strings.Contains(string(tmrRaw), "RandomizedDelaySec=15m") {
		t.Fatalf("unexpected timer unit: %s (err=%v)", string(tmrRaw), err)
	}

	removed, err := mgr.Remove(context.Background(), BackendSystemd, false)
	if err != nil || len(removed) != 2 {
		t.Fatalf("Remove systemd failed: removed=%v err=%v", removed, err)
	}
}

func TestCron_SystemAndUserScope(t *testing.T) {
	dir := t.TempDir()
	var userCrontab string

	mgr := &Manager{
		Runner:   &schedMockRunner{},
		GOOS:     "linux",
		GetEUID:  func() int { return 1000 },
		CronDDir: dir,
		ReadUserCrontab: func(context.Context) (string, error) {
			return userCrontab, nil
		},
		WriteUserCrontab: func(_ context.Context, content string) error {
			userCrontab = content
			return nil
		},
	}

	// 비루트에서 시스템 스케줄 시도 시 ErrRootRequired
	if _, err := mgr.Setup(context.Background(), Spec{Backend: BackendCron, At: "03:00", BinaryPath: "/bin/secaudit"}); !errors.Is(err, ErrRootRequired) {
		t.Fatalf("expected ErrRootRequired, got %v", err)
	}

	// 사용자 스코프 cron 등록
	userCrontab = "0 1 * * * /usr/bin/echo keep-me\n"
	st, err := mgr.Setup(context.Background(), Spec{
		Backend:         BackendCron,
		UserScope:       true,
		At:              "03:00",
		RandomDelayMin:  10,
		BinaryPath:      "/usr/local/bin/secaudit",
		AgentConfigPath: "/home/user/.config/secaudit/agent.json",
		TargetID:        "tgt_u1",
	})
	if err != nil || !st.Installed || !st.Active {
		t.Fatalf("user cron setup failed: st=%+v err=%v", st, err)
	}
	if !strings.Contains(userCrontab, "keep-me") || !strings.Contains(userCrontab, cronBeginMarker) {
		t.Fatalf("unexpected user crontab:\n%s", userCrontab)
	}

	// 사용자 cron 제거 시 기존 사용자 라인은 보존
	removed, err := mgr.Remove(context.Background(), BackendCron, true)
	if err != nil || len(removed) != 1 || !strings.Contains(userCrontab, "keep-me") || strings.Contains(userCrontab, cronBeginMarker) {
		t.Fatalf("user cron remove failed: removed=%v err=%v crontab=%q", removed, err, userCrontab)
	}
}

func TestLaunchd_MacOSSetupAndRemove(t *testing.T) {
	dir := t.TempDir()
	runner := &schedMockRunner{}
	mgr := &Manager{
		Runner:           runner,
		GOOS:             "darwin",
		GetEUID:          func() int { return 0 },
		LaunchDaemonsDir: dir,
	}

	st, err := mgr.Setup(context.Background(), Spec{
		Backend:         BackendLaunchd,
		At:              "04:30",
		RandomDelayMin:  0,
		BinaryPath:      "/usr/local/bin/secaudit",
		AgentConfigPath: "/etc/secaudit/agent.json",
	})
	if err != nil || !st.Installed || !st.Active {
		t.Fatalf("launchd setup failed: st=%+v err=%v", st, err)
	}
	plistPath := filepath.Join(dir, launchdLabel+".plist")
	raw, err := os.ReadFile(plistPath)
	if err != nil || !strings.Contains(string(raw), "<integer>4</integer>") || !strings.Contains(string(raw), "<integer>30</integer>") {
		t.Fatalf("unexpected plist: %s (err=%v)", string(raw), err)
	}

	removed, err := mgr.Remove(context.Background(), BackendLaunchd, false)
	if err != nil || len(removed) != 1 {
		t.Fatalf("launchd remove failed: removed=%v err=%v", removed, err)
	}
}

func TestParseTimeHHMM_AndFormatSetupCommand(t *testing.T) {
	if _, _, err := ParseTimeHHMM("25:00"); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("expected ErrInvalidTime, got %v", err)
	}
	cmd := FormatSetupCommand("tgt_01", "https://sec.local/api/v1/ingest/reports", "sa_live_abc", "03:00", 15, BackendAuto, false, []string{"prod", "web"})
	if !strings.HasPrefix(cmd, "sudo secaudit --setup-schedule") || !strings.Contains(cmd, "--target-id tgt_01") || !strings.Contains(cmd, "--at 03:00") {
		t.Fatalf("unexpected setup command: %s", cmd)
	}
}
