// =======================================
// @author : parkjunhong77@gmail.com
// @title : Linux systemd service 및 timer 유닛 생성·상태 조회·제거 백엔드
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package schedule

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

const (
	systemdServiceName = "secaudit-daily.service"
	systemdTimerName   = "secaudit-daily.timer"
)

func (m *Manager) systemdUnitPaths(userScope bool) (servicePath, timerPath string, err error) {
	var dir string
	if userScope {
		home, hErr := m.homeDir()
		if hErr != nil {
			return "", "", fmt.Errorf("홈 디렉토리 조회 실패: %w", hErr)
		}
		dir = filepath.Join(home, ".config", "systemd", "user")
	} else {
		dir = m.SystemdSystemDir
		if dir == "" {
			dir = "/etc/systemd/system"
		}
	}
	return filepath.Join(dir, systemdServiceName), filepath.Join(dir, systemdTimerName), nil
}

// RenderSystemdUnits는 secaudit-daily.service 및 secaudit-daily.timer 유닛 본문을 생성합니다.
func RenderSystemdUnits(spec Spec) (serviceUnit, timerUnit string, err error) {
	iv, err := ParseInterval(spec.Interval)
	if err != nil {
		return "", "", err
	}
	at := strings.TrimSpace(spec.At)
	if at == "" {
		at = config.DefaultScheduleAt
	}
	h, min, err := ParseTimeHHMM(at)
	if err != nil {
		return "", "", err
	}
	execArgs := []string{
		systemdQuote(spec.BinaryPath),
		"--daily",
	}
	if strings.TrimSpace(spec.AgentConfigPath) != "" {
		execArgs = append(execArgs, "--agent-config", systemdQuote(spec.AgentConfigPath))
	}
	if spec.Offline {
		execArgs = append(execArgs, "--offline")
	}

	serviceUnit = fmt.Sprintf(`[Unit]
Description=secaudit Daily Full Security Audit Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=%s=daily_systemd
ExecStart=%s
Nice=10
IOSchedulingClass=best-effort
TimeoutStartSec=15m
`, config.EnvScheduleMode, strings.Join(execArgs, " "))

	if iv.IsDaily() {
		delayLine := ""
		if spec.RandomDelayMin > 0 {
			delayLine = fmt.Sprintf("RandomizedDelaySec=%dm\n", spec.RandomDelayMin)
		}
		timerUnit = fmt.Sprintf(`[Unit]
Description=Run secaudit Daily Security Audit once a day

[Timer]
OnCalendar=*-*-* %02d:%02d:00
%sPersistent=true
Unit=%s

[Install]
WantedBy=timers.target
`, h, min, delayLine, systemdServiceName)
		return serviceUnit, timerUnit, nil
	}

	var activeSec string
	switch iv.Unit {
	case "m":
		activeSec = fmt.Sprintf("%dmin", iv.Value)
	case "h":
		activeSec = fmt.Sprintf("%dh", iv.Value)
	default:
		activeSec = fmt.Sprintf("%dd", iv.Value)
	}
	delayMin := spec.RandomDelayMin
	if delayMin >= iv.Minutes {
		delayMin = iv.Minutes / 2
	}
	delayLine := ""
	if delayMin > 0 {
		delayLine = fmt.Sprintf("RandomizedDelaySec=%dm\n", delayMin)
	}
	timerUnit = fmt.Sprintf(`[Unit]
Description=Run secaudit Security Audit every %s

[Timer]
OnActiveSec=2m
OnUnitActiveSec=%s
%sPersistent=true
Unit=%s

[Install]
WantedBy=timers.target
`, iv.Raw, activeSec, delayLine, systemdServiceName)

	return serviceUnit, timerUnit, nil
}

func (m *Manager) setupSystemd(ctx context.Context, spec Spec) error {
	svcPath, tmrPath, err := m.systemdUnitPaths(spec.UserScope)
	if err != nil {
		return err
	}
	svcBody, tmrBody, err := RenderSystemdUnits(spec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(svcPath), 0o755); err != nil {
		return fmt.Errorf("systemd 유닛 디렉토리 생성 실패: %w", err)
	}
	if err := os.WriteFile(svcPath, []byte(svcBody), 0o644); err != nil {
		return fmt.Errorf("systemd 서비스 유닛 저장 실패 (%s): %w", svcPath, err)
	}
	if err := os.WriteFile(tmrPath, []byte(tmrBody), 0o644); err != nil {
		return fmt.Errorf("systemd 타이머 유닛 저장 실패 (%s): %w", tmrPath, err)
	}

	if m.Runner != nil {
		if res := m.runSystemctl(ctx, spec.UserScope, "daemon-reload"); res.ExitCode != 0 {
			return fmt.Errorf("systemctl daemon-reload 실패: %s", strings.TrimSpace(res.Stderr))
		}
		if res := m.runSystemctl(ctx, spec.UserScope, "enable", systemdTimerName); res.ExitCode != 0 {
			return fmt.Errorf("systemctl enable %s 실패: %s", systemdTimerName, strings.TrimSpace(res.Stderr))
		}
		if res := m.runSystemctl(ctx, spec.UserScope, "restart", systemdTimerName); res.ExitCode != 0 {
			return fmt.Errorf("systemctl restart %s 실패: %s", systemdTimerName, strings.TrimSpace(res.Stderr))
		}
	}
	return nil
}

func (m *Manager) inspectSystemd(ctx context.Context, userScope bool, st *Status) {
	svcPath, tmrPath, err := m.systemdUnitPaths(userScope)
	if err != nil {
		return
	}
	_, sErr := os.Stat(svcPath)
	_, tErr := os.Stat(tmrPath)
	if sErr == nil || tErr == nil {
		st.Installed = true
		if sErr == nil {
			st.UnitPaths = append(st.UnitPaths, svcPath)
		}
		if tErr == nil {
			st.UnitPaths = append(st.UnitPaths, tmrPath)
		}
	}
	if !st.Installed || m.Runner == nil {
		return
	}

	actRes := m.runSystemctl(ctx, userScope, "is-active", systemdTimerName)
	st.Active = actRes.ExitCode == 0 && strings.TrimSpace(actRes.Stdout) == "active"

	showTmr := m.runSystemctl(ctx, userScope, "show", systemdTimerName, "--property=NextElapseUSecRealtime,NextElapseUSecMonotonic,LastTriggerUSec")
	if showTmr.ExitCode == 0 {
		props := parseKeyValues(showTmr.Stdout)
		if v := props["NextElapseUSecRealtime"]; v != "" && v != "n/a" {
			st.NextRunAt = v
		} else if mv := props["NextElapseUSecMonotonic"]; mv != "" && mv != "n/a" && mv != "infinity" {
			st.NextRunAt = mv
		}
		if v := props["LastTriggerUSec"]; v != "" && v != "n/a" {
			st.LastRunAt = v
		}
	}
	showSvc := m.runSystemctl(ctx, userScope, "show", systemdServiceName, "--property=Result")
	if showSvc.ExitCode == 0 {
		props := parseKeyValues(showSvc.Stdout)
		if v := props["Result"]; v != "" {
			st.LastResult = v
		}
	}
}

func (m *Manager) removeSystemd(ctx context.Context, userScope bool) ([]string, error) {
	svcPath, tmrPath, err := m.systemdUnitPaths(userScope)
	if err != nil {
		return nil, err
	}
	if m.Runner != nil {
		if res := m.runSystemctl(ctx, userScope, "disable", "--now", systemdTimerName); res.ExitCode != 0 && res.Err != nil {
			// 타이머가 이미 비활성/미설치 상태여도 유닛 파일 정리를 계속 진행합니다.
		}
	}
	var removed []string
	for _, p := range []string{tmrPath, svcPath} {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("systemd 유닛 삭제 실패 (%s): %w", p, err)
		}
	}
	if len(removed) > 0 && m.Runner != nil {
		if res := m.runSystemctl(ctx, userScope, "daemon-reload"); res.ExitCode != 0 {
			return removed, fmt.Errorf("systemctl daemon-reload 실패: %s", strings.TrimSpace(res.Stderr))
		}
	}
	return removed, nil
}

func (m *Manager) runSystemctl(ctx context.Context, userScope bool, args ...string) sysenv.CmdResult {
	fullArgs := args
	if userScope {
		fullArgs = append([]string{"--user"}, args...)
	}
	return m.Runner.Run(ctx, 15*time.Second, nil, "systemctl", fullArgs...)
}

func systemdQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"\\") {
		return s
	}
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func parseKeyValues(out string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}
