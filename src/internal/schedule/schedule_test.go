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
			"systemctl show secaudit-daily.timer --property=NextElapseUSecRealtime,NextElapseUSecMonotonic,LastTriggerUSec": {
				ExitCode: 0,
				Stdout:   "NextElapseUSecRealtime=Tue 2026-12-29 03:07:12 KST\nNextElapseUSecMonotonic=infinity\nLastTriggerUSec=Mon 2026-12-28 03:04:11 KST\n",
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
	foundRestart := false
	for _, cmd := range runner.cmds {
		if cmd == "systemctl restart secaudit-daily.timer" {
			foundRestart = true
			break
		}
	}
	if !foundRestart {
		t.Fatalf("expected systemctl restart secaudit-daily.timer in cmds, got %v", runner.cmds)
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
	cmd := FormatSetupCommand("tgt_01", "https://sec.local/api/v1/ingest/reports", "sa_live_abc", "6h", "03:00", 15, BackendAuto, false, []string{"prod", "web"})
	if !strings.HasPrefix(cmd, "sudo secaudit --setup-schedule") || !strings.Contains(cmd, "--target-id tgt_01") || !strings.Contains(cmd, "--interval 6h") || !strings.Contains(cmd, "--at 03:00") {
		t.Fatalf("unexpected setup command: %s", cmd)
	}
}

func TestParseInterval(t *testing.T) {
	valid := []struct {
		in      string
		raw     string
		val     int
		unit    string
		mins    int
		secs    int
		isDaily bool
	}{
		{"", "1d", 1, "d", 1440, 86400, true},
		{"1m", "1m", 1, "m", 1, 60, false},
		{"30m", "30m", 30, "m", 30, 1800, false},
		{"6H", "6h", 6, "h", 360, 21600, false},
		{"24h", "24h", 24, "h", 1440, 86400, true},
		{"1d", "1d", 1, "d", 1440, 86400, true},
		{"7d", "7d", 7, "d", 10080, 604800, false},
		{"365d", "365d", 365, "d", 525600, 31536000, false},
	}
	for _, tc := range valid {
		iv, err := ParseInterval(tc.in)
		if err != nil {
			t.Fatalf("ParseInterval(%q) unexpected error: %v", tc.in, err)
		}
		if iv.Raw != tc.raw || iv.Value != tc.val || iv.Unit != tc.unit || iv.Minutes != tc.mins || iv.Seconds != tc.secs || iv.IsDaily() != tc.isDaily {
			t.Fatalf("ParseInterval(%q) = %+v, want raw=%s val=%d unit=%s mins=%d secs=%d daily=%t",
				tc.in, iv, tc.raw, tc.val, tc.unit, tc.mins, tc.secs, tc.isDaily)
		}
	}

	invalid := []string{"0m", "01h", "-5m", "1.5h", "24x", "366d", "999d", "m", "10"}
	for _, bad := range invalid {
		if _, err := ParseInterval(bad); !errors.Is(err, ErrInvalidInterval) {
			t.Fatalf("ParseInterval(%q): expected ErrInvalidInterval, got %v", bad, err)
		}
	}
}

func TestRenderSystemdUnits_IntervalsAndDelayCap(t *testing.T) {
	base := Spec{BinaryPath: "/usr/local/bin/secaudit", AgentConfigPath: "/etc/secaudit/agent.json", At: "03:00", RandomDelayMin: 15}

	// 30m -> OnActiveSec=2m + OnUnitActiveSec=30min + RandomizedDelaySec=15m
	s30 := base
	s30.Interval = "30m"
	_, tmr30, err := RenderSystemdUnits(s30)
	if err != nil {
		t.Fatalf("RenderSystemdUnits(30m): %v", err)
	}
	if !strings.Contains(tmr30, "OnActiveSec=2m") || strings.Contains(tmr30, "OnBootSec=") || !strings.Contains(tmr30, "OnUnitActiveSec=30min") || !strings.Contains(tmr30, "RandomizedDelaySec=15m") {
		t.Fatalf("unexpected 30m timer:\n%s", tmr30)
	}

	// 5m with 15m delay -> capped to 2m
	s5 := base
	s5.Interval = "5m"
	_, tmr5, err := RenderSystemdUnits(s5)
	if err != nil {
		t.Fatalf("RenderSystemdUnits(5m): %v", err)
	}
	if !strings.Contains(tmr5, "OnActiveSec=2m") || strings.Contains(tmr5, "OnBootSec=") || !strings.Contains(tmr5, "OnUnitActiveSec=5min") || !strings.Contains(tmr5, "RandomizedDelaySec=2m") {
		t.Fatalf("expected OnActiveSec=2m and delay cap 2m for 5m interval:\n%s", tmr5)
	}

	// 6h -> OnActiveSec=2m + OnUnitActiveSec=6h
	s6h := base
	s6h.Interval = "6h"
	_, tmr6h, err := RenderSystemdUnits(s6h)
	if err != nil || !strings.Contains(tmr6h, "OnActiveSec=2m") || !strings.Contains(tmr6h, "OnUnitActiveSec=6h") {
		t.Fatalf("unexpected 6h timer (err=%v):\n%s", err, tmr6h)
	}

	// 1d -> OnCalendar=*-*-* 03:00:00
	s1d := base
	s1d.Interval = "1d"
	_, tmr1d, err := RenderSystemdUnits(s1d)
	if err != nil || !strings.Contains(tmr1d, "OnCalendar=*-*-* 03:00:00") || strings.Contains(tmr1d, "OnUnitActiveSec") {
		t.Fatalf("unexpected 1d timer (err=%v):\n%s", err, tmr1d)
	}
}

func TestRenderCronEntry_Intervals(t *testing.T) {
	base := Spec{BinaryPath: "/usr/local/bin/secaudit", AgentConfigPath: "/etc/secaudit/agent.json", At: "03:00", RandomDelayMin: 0}

	s15m := base
	s15m.Interval = "15m"
	out15m, err := RenderCronEntry(s15m)
	if err != nil || !strings.Contains(out15m, "*/15 * * * * root ") {
		t.Fatalf("unexpected 15m cron (err=%v):\n%s", err, out15m)
	}

	s6h := base
	s6h.Interval = "6h"
	out6h, err := RenderCronEntry(s6h)
	if err != nil || !strings.Contains(out6h, "0 */6 * * * root ") {
		t.Fatalf("unexpected 6h cron (err=%v):\n%s", err, out6h)
	}

	s3d := base
	s3d.Interval = "3d"
	out3d, err := RenderCronEntry(s3d)
	if err != nil || !strings.Contains(out3d, "0 3 */3 * * root ") {
		t.Fatalf("unexpected 3d cron (err=%v):\n%s", err, out3d)
	}

	s1d := base
	s1d.Interval = "1d"
	out1d, err := RenderCronEntry(s1d)
	if err != nil || !strings.Contains(out1d, "0 3 * * * root ") {
		t.Fatalf("unexpected 1d cron (err=%v):\n%s", err, out1d)
	}
}

func TestRenderLaunchdPlist_Intervals(t *testing.T) {
	base := Spec{BinaryPath: "/usr/local/bin/secaudit", AgentConfigPath: "/etc/secaudit/agent.json", At: "03:00", RandomDelayMin: 0}

	s30m := base
	s30m.Interval = "30m"
	p30m, err := RenderLaunchdPlist(s30m, "/var/log/secaudit-daily.log")
	if err != nil || !strings.Contains(p30m, "<key>StartInterval</key>") || !strings.Contains(p30m, "<integer>1800</integer>") || strings.Contains(p30m, "StartCalendarInterval") {
		t.Fatalf("unexpected 30m plist (err=%v):\n%s", err, p30m)
	}

	s1d := base
	s1d.Interval = "1d"
	p1d, err := RenderLaunchdPlist(s1d, "/var/log/secaudit-daily.log")
	if err != nil || !strings.Contains(p1d, "<key>StartCalendarInterval</key>") || strings.Contains(p1d, "StartInterval") {
		t.Fatalf("unexpected 1d plist (err=%v):\n%s", err, p1d)
	}
}

func TestSystemd_InspectMonotonicNextElapseFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, systemdServiceName), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("write service failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, systemdTimerName), []byte("[Timer]\nOnActiveSec=2m\nOnUnitActiveSec=4h\n"), 0o644); err != nil {
		t.Fatalf("write timer failed: %v", err)
	}
	runner := &schedMockRunner{
		results: map[string]sysenv.CmdResult{
			"systemctl is-active secaudit-daily.timer": {ExitCode: 0, Stdout: "active\n"},
			"systemctl show secaudit-daily.timer --property=NextElapseUSecRealtime,NextElapseUSecMonotonic,LastTriggerUSec": {
				ExitCode: 0,
				Stdout:   "NextElapseUSecRealtime=\nNextElapseUSecMonotonic=3h 58min 10s\nLastTriggerUSec=Wed 2026-12-31 17:45:00 KST\n",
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
	st, err := mgr.Status(context.Background(), BackendSystemd, false, "")
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if st.NextRunAt != "3h 58min 10s" {
		t.Fatalf("expected monotonic fallback NextRunAt, got %q", st.NextRunAt)
	}
}
