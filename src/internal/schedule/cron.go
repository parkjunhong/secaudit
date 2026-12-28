// =======================================
// @author : parkjunhong77@gmail.com
// @title : Linux cron(/etc/cron.d 및 사용자 crontab) 스케줄 백엔드
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package schedule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/config"
)

const (
	cronSystemFilename = "secaudit-daily"
	cronBeginMarker    = "# BEGIN secaudit-daily (managed by secaudit)"
	cronEndMarker      = "# END secaudit-daily"
)

// RenderCronEntry는 /etc/cron.d(시스템) 또는 사용자 crontab 항목 본문을 생성합니다.
func RenderCronEntry(spec Spec) (string, error) {
	h, min, err := ParseTimeHHMM(spec.At)
	if err != nil {
		return "", err
	}
	offset := DeterministicMinuteOffset(spec.TargetID+"|"+spec.AgentConfigPath, spec.RandomDelayMin)
	totalMin := (h*60 + min + offset) % (24 * 60)
	runH := totalMin / 60
	runM := totalMin % 60

	var cmdParts []string
	cmdParts = append(cmdParts, fmt.Sprintf("%s=daily_cron", config.EnvScheduleMode))
	cmdParts = append(cmdParts, shellQuote(spec.BinaryPath), "--daily")
	if strings.TrimSpace(spec.AgentConfigPath) != "" {
		cmdParts = append(cmdParts, "--agent-config", shellQuote(spec.AgentConfigPath))
	}
	if spec.Offline {
		cmdParts = append(cmdParts, "--offline")
	}

	if spec.UserScope {
		return fmt.Sprintf("%s\n%d %d * * * %s >/dev/null 2>&1\n%s\n",
			cronBeginMarker, runM, runH, strings.Join(cmdParts, " "), cronEndMarker), nil
	}
	return fmt.Sprintf("# Managed by secaudit --setup-schedule\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n%d %d * * * root %s >/dev/null 2>&1\n",
		runM, runH, strings.Join(cmdParts, " ")), nil
}

func (m *Manager) cronSystemPath() string {
	dir := m.CronDDir
	if dir == "" {
		dir = "/etc/cron.d"
	}
	return filepath.Join(dir, cronSystemFilename)
}

func (m *Manager) setupCron(ctx context.Context, spec Spec) error {
	body, err := RenderCronEntry(spec)
	if err != nil {
		return err
	}
	if !spec.UserScope {
		p := m.cronSystemPath()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fmt.Errorf("cron 디렉토리 생성 실패: %w", err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return fmt.Errorf("cron 파일 저장 실패 (%s): %w", p, err)
		}
		return nil
	}

	existing, err := m.readUserCrontab(ctx)
	if err != nil {
		return err
	}
	cleaned := stripCronBlock(existing)
	var out strings.Builder
	if strings.TrimSpace(cleaned) != "" {
		out.WriteString(strings.TrimRight(cleaned, "\n"))
		out.WriteString("\n")
	}
	out.WriteString(body)
	return m.writeUserCrontab(ctx, out.String())
}

func (m *Manager) inspectCron(ctx context.Context, userScope bool, st *Status) {
	if !userScope {
		p := m.cronSystemPath()
		if raw, err := os.ReadFile(p); err == nil {
			st.Installed = true
			st.Active = true
			st.UnitPaths = append(st.UnitPaths, p)
			if expr := parseCronTimeFromContent(string(raw)); expr != "" {
				st.NextRunAt = expr
			}
		}
		return
	}
	content, err := m.readUserCrontab(ctx)
	if err == nil && strings.Contains(content, cronBeginMarker) {
		st.Installed = true
		st.Active = true
		st.UnitPaths = append(st.UnitPaths, "user crontab")
		if expr := parseCronTimeFromContent(extractCronBlock(content)); expr != "" {
			st.NextRunAt = expr
		}
	}
}

func (m *Manager) removeCron(ctx context.Context, userScope bool) ([]string, error) {
	if !userScope {
		p := m.cronSystemPath()
		if err := os.Remove(p); err == nil {
			return []string{p}, nil
		} else if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		} else {
			return nil, fmt.Errorf("cron 파일 삭제 실패 (%s): %w", p, err)
		}
	}
	content, err := m.readUserCrontab(ctx)
	if err != nil || !strings.Contains(content, cronBeginMarker) {
		return nil, nil
	}
	cleaned := stripCronBlock(content)
	if err := m.writeUserCrontab(ctx, cleaned); err != nil {
		return nil, err
	}
	return []string{"user crontab"}, nil
}

func (m *Manager) readUserCrontab(ctx context.Context) (string, error) {
	if m.ReadUserCrontab != nil {
		return m.ReadUserCrontab(ctx)
	}
	if m.Runner == nil {
		return "", nil
	}
	res := m.Runner.Run(ctx, 10*time.Second, nil, "crontab", "-l")
	if res.ExitCode != 0 {
		// crontab이 아직 없는 경우 정상 빈 상태로 처리
		low := strings.ToLower(res.Stderr)
		if strings.Contains(low, "no crontab") {
			return "", nil
		}
		return "", fmt.Errorf("crontab -l 실패: %s", strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

func (m *Manager) writeUserCrontab(ctx context.Context, content string) error {
	if m.WriteUserCrontab != nil {
		return m.WriteUserCrontab(ctx, content)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "crontab", "-")
	cmd.Stdin = strings.NewReader(content)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("crontab 반영 실패: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func stripCronBlock(content string) string {
	lines := strings.Split(content, "\n")
	var out []string
	skip := false
	for _, l := range lines {
		if strings.TrimSpace(l) == cronBeginMarker {
			skip = true
			continue
		}
		if strings.TrimSpace(l) == cronEndMarker {
			skip = false
			continue
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func extractCronBlock(content string) string {
	lines := strings.Split(content, "\n")
	var out []string
	in := false
	for _, l := range lines {
		if strings.TrimSpace(l) == cronBeginMarker {
			in = true
			continue
		}
		if strings.TrimSpace(l) == cronEndMarker {
			break
		}
		if in {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func parseCronTimeFromContent(content string) string {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.Contains(strings.Split(t, " ")[0], "=") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) >= 5 {
			return fmt.Sprintf("매일 %02s:%02s (cron)", fields[1], fields[0])
		}
	}
	return ""
}
