// =======================================
// @author : parkjunhong77@gmail.com
// @title : macOS launchd(LaunchDaemons / LaunchAgents) 스케줄 백엔드
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3 or higher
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
)

const launchdLabel = "com.parkjunhong.secaudit.daily"

func (m *Manager) launchdPlistPath(userScope bool) (string, error) {
	if userScope {
		home, err := m.homeDir()
		if err != nil {
			return "", fmt.Errorf("홈 디렉토리 조회 실패: %w", err)
		}
		return filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist"), nil
	}
	dir := m.LaunchDaemonsDir
	if dir == "" {
		dir = "/Library/LaunchDaemons"
	}
	return filepath.Join(dir, launchdLabel+".plist"), nil
}

// RenderLaunchdPlist는 macOS launchd용 XML plist 본문을 생성합니다.
func RenderLaunchdPlist(spec Spec, logPath string) (string, error) {
	iv, err := ParseInterval(spec.Interval)
	if err != nil {
		return "", err
	}
	at := strings.TrimSpace(spec.At)
	if at == "" {
		at = config.DefaultScheduleAt
	}
	h, min, err := ParseTimeHHMM(at)
	if err != nil {
		return "", err
	}
	offset := DeterministicMinuteOffset(spec.TargetID+"|"+spec.AgentConfigPath, spec.RandomDelayMin)
	totalMin := (h*60 + min + offset) % (24 * 60)
	runH := totalMin / 60
	runM := totalMin % 60

	args := []string{spec.BinaryPath, "--daily"}
	if strings.TrimSpace(spec.AgentConfigPath) != "" {
		args = append(args, "--agent-config", spec.AgentConfigPath)
	}
	if spec.Offline {
		args = append(args, "--offline")
	}

	var argXML strings.Builder
	for _, a := range args {
		fmt.Fprintf(&argXML, "    <string>%s</string>\n", xmlEscape(a))
	}

	var scheduleXML string
	if iv.IsDaily() {
		scheduleXML = fmt.Sprintf(`  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>%d</integer>
    <key>Minute</key>
    <integer>%d</integer>
  </dict>`, runH, runM)
	} else {
		scheduleXML = fmt.Sprintf(`  <key>StartInterval</key>
  <integer>%d</integer>`, iv.Seconds)
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>%s</key>
    <string>daily_launchd</string>
  </dict>
%s
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, launchdLabel, argXML.String(), config.EnvScheduleMode, scheduleXML, xmlEscape(logPath), xmlEscape(logPath)), nil
}

func (m *Manager) launchdDomain(userScope bool) string {
	if userScope {
		return fmt.Sprintf("gui/%d", m.euid())
	}
	return "system"
}

func (m *Manager) setupLaunchd(ctx context.Context, spec Spec) error {
	plistPath, err := m.launchdPlistPath(spec.UserScope)
	if err != nil {
		return err
	}
	logPath := "/var/log/secaudit-daily.log"
	if spec.UserScope {
		if home, hErr := m.homeDir(); hErr == nil {
			logPath = filepath.Join(home, "Library", "Logs", "secaudit-daily.log")
		}
	}
	body, err := RenderLaunchdPlist(spec, logPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return fmt.Errorf("launchd 디렉토리 생성 실패: %w", err)
	}
	if err := os.WriteFile(plistPath, []byte(body), 0o644); err != nil {
		return fmt.Errorf("launchd plist 저장 실패 (%s): %w", plistPath, err)
	}

	if m.Runner != nil {
		domain := m.launchdDomain(spec.UserScope)
		// 기존 등록이 남아 있을 수 있으므로 bootout 결과와 무관하게 bootstrap을 이어서 수행합니다.
		bootoutRes := m.Runner.Run(ctx, 10*time.Second, nil, "launchctl", "bootout", domain, plistPath)
		if bootoutRes.ExitCode != 0 && bootoutRes.Err != nil {
			// 미등록 상태의 bootout 오류는 정상 케이스
		}
		res := m.Runner.Run(ctx, 10*time.Second, nil, "launchctl", "bootstrap", domain, plistPath)
		if res.ExitCode != 0 {
			return fmt.Errorf("launchctl bootstrap 실패: %s", strings.TrimSpace(res.Stderr))
		}
	}
	return nil
}

func (m *Manager) inspectLaunchd(ctx context.Context, userScope bool, st *Status) {
	plistPath, err := m.launchdPlistPath(userScope)
	if err != nil {
		return
	}
	if _, sErr := os.Stat(plistPath); sErr == nil {
		st.Installed = true
		st.UnitPaths = append(st.UnitPaths, plistPath)
	}
	if !st.Installed || m.Runner == nil {
		return
	}
	target := m.launchdDomain(userScope) + "/" + launchdLabel
	res := m.Runner.Run(ctx, 10*time.Second, nil, "launchctl", "print", target)
	st.Active = res.ExitCode == 0
}

func (m *Manager) removeLaunchd(ctx context.Context, userScope bool) ([]string, error) {
	plistPath, err := m.launchdPlistPath(userScope)
	if err != nil {
		return nil, err
	}
	if m.Runner != nil {
		bootoutRes := m.Runner.Run(ctx, 10*time.Second, nil, "launchctl", "bootout", m.launchdDomain(userScope), plistPath)
		if bootoutRes.ExitCode != 0 && bootoutRes.Err != nil {
			// 이미 언로드된 상태여도 plist 파일 제거를 계속 진행합니다.
		}
	}
	if err := os.Remove(plistPath); err == nil {
		return []string{plistPath}, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else {
		return nil, fmt.Errorf("launchd plist 삭제 실패 (%s): %w", plistPath, err)
	}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
