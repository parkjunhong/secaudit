// =======================================
// @author : parkjunhong77@gmail.com
// @title : 중앙 플랫폼 연동(--daily, rec-api 전송/Outbox, Ping/Heartbeat, OS 스케줄 관리) CLI 핸들러
// @license : Apache License 2.0
// @since : 2026-12-28
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/ingest"
	"github.com/parkjunhong/secaudit/src/internal/notify"
	"github.com/parkjunhong/secaudit/src/internal/schedule"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// resolveEffectiveAgentSettings는 agent.json과 CLI 플래그를 병합하여 유효한 연동 설정과 API KEY를 반환합니다.
func resolveEffectiveAgentSettings(opts *CLIOptions) (cfg config.AgentConfig, cfgPath, pushKey string, err error) {
	cfgPath = config.ResolveAgentConfigPathForRead(opts.AgentConfigPath, opts.UserSchedule)
	cfg, _, err = config.LoadAgentConfig(cfgPath, opts.UserSchedule)
	if err != nil {
		return cfg, cfgPath, "", err
	}

	if opts.TargetID != "" {
		cfg.TargetID = opts.TargetID
	}
	if opts.PushURL != "" {
		cfg.PushURL = opts.PushURL
	}
	if opts.PushCACert != "" {
		cfg.CACertPath = config.ExpandPath(opts.PushCACert)
	}
	if len(opts.Tags) > 0 {
		cfg.Tags = opts.Tags
	}
	if opts.OutboxDir != "" {
		cfg.OutboxDir = config.ExpandPath(opts.OutboxDir)
	}
	if opts.HistoryDir != "" {
		cfg.HistoryDir = config.ExpandPath(opts.HistoryDir)
	}
	if opts.ScheduleInterval != "" {
		cfg.ScheduleInterval = opts.ScheduleInterval
	}
	if opts.ScheduleAt != "" {
		cfg.ScheduleAt = opts.ScheduleAt
	}
	if opts.RandomDelay != nil {
		cfg.RandomDelayMin = *opts.RandomDelay
	}
	if opts.Scheduler != "" {
		cfg.Scheduler = opts.Scheduler
	}
	if len(opts.CertDirs) > 0 {
		cfg.CertDirs = opts.CertDirs
	}
	if len(opts.SecretDirs) > 0 {
		cfg.SecretDirs = opts.SecretDirs
	}
	if opts.Offline {
		cfg.Offline = true
	}
	cfg.Normalize(opts.UserSchedule)

	pushKey, err = config.ResolvePushKey(opts.PushKey, opts.PushKeyFile, cfg)
	if err != nil {
		return cfg, cfgPath, "", err
	}
	return cfg, cfgPath, pushKey, nil
}

func newIngestClientFromSettings(cfg config.AgentConfig, pushKey string) (*ingest.Client, error) {
	return ingest.NewClient(ingest.ClientConfig{
		PushURL:     cfg.PushURL,
		TargetID:    cfg.TargetID,
		AgentKey:    pushKey,
		CACertPath:  cfg.CACertPath,
		ToolVersion: Version,
	})
}

func runPingCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	cfg, _, pushKey, err := resolveEffectiveAgentSettings(opts)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	client, err := newIngestClientFromSettings(cfg, pushKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
		return &exitError{code: 1, err: err}
	}

	spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
	spinner.Start("rec-api 연결 및 연동 KEY 유효성 확인 중")
	resp, pErr := client.Ping(ctx)
	spinner.Clear()
	if pErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m Ping 실패 (%s): %v\n", client.PingURL(), pErr)
		return &exitError{code: 1, err: pErr}
	}

	if opts.Format == "json" {
		raw, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(raw))
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "PING OK (%s)\n  - Target ID   : %s\n  - Target Name : %s\n  - Key ID      : %s\n  - Status      : %s\n",
		client.PingURL(), resp.TargetID, resp.TargetName, resp.KeyID, resp.Status)
	return nil
}

func runHeartbeatCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	cfg, cfgPath, pushKey, err := resolveEffectiveAgentSettings(opts)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	client, err := newIngestClientFromSettings(cfg, pushKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
		return &exitError{code: 1, err: err}
	}

	osInfo := sysenv.DetectOS(ctx, deps.runner)
	agentID := sysenv.CollectAgentIdentity(ctx, deps.runner, osInfo, sysenv.IdentityOptions{
		TargetID:    cfg.TargetID,
		ToolVersion: Version,
		Tags:        cfg.Tags,
	})
	ob := ingest.NewOutbox(cfg.OutboxDir, cfg.OutboxRetentionDays, cfg.OutboxMaxItems)
	obSt, _ := ob.Stats()

	schedMgr := schedule.NewManager(deps.runner)
	schedSt, _ := schedMgr.Status(ctx, schedule.BackendAuto, opts.UserSchedule, cfgPath)

	spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
	spinner.Start("rec-api Heartbeat 전송 중")
	hbResp, hErr := client.SendHeartbeat(ctx, ingest.HeartbeatRequest{
		MachineID:     agentID.MachineID,
		Hostname:      agentID.Hostname,
		ToolVersion:   Version,
		OutboxPending: obSt.Pending,
		NextRunAt:     schedSt.NextRunAt,
	})
	spinner.Clear()
	if hErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m Heartbeat 전송 실패: %v\n", hErr)
		return &exitError{code: 1, err: hErr}
	}
	_, _ = fmt.Fprintf(stdout, "HEARTBEAT OK (status=%s, server_time=%s, outbox_pending=%d)\n",
		hbResp.Status, hbResp.ServerTime, obSt.Pending)
	return nil
}

func runFlushOutboxCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	cfg, _, pushKey, err := resolveEffectiveAgentSettings(opts)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	ob := ingest.NewOutbox(cfg.OutboxDir, cfg.OutboxRetentionDays, cfg.OutboxMaxItems)
	before, _ := ob.Stats()
	if before.Pending == 0 {
		_, _ = fmt.Fprintf(stdout, "Outbox 대기 보고서가 없습니다 (%s, dead-letter=%d)\n", cfg.OutboxDir, before.DeadLetter)
		return nil
	}

	client, err := newIngestClientFromSettings(cfg, pushKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
		return &exitError{code: 1, err: err}
	}

	spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
	spinner.Start("Outbox 미전송 보고서 일괄 전송 중")
	res, fErr := ob.Flush(ctx, client, spinner.UpdateLabel)
	spinner.Clear()

	for _, w := range res.Warnings {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 서버 경고: %s\n", w)
	}
	_, _ = fmt.Fprintf(stdout, "Outbox 전송 결과 (%s)\n  - 전송 완료 : %d건\n  - 중복 정리 : %d건\n  - 격리(DLQ) : %d건\n  - 잔여 대기 : %d건\n",
		cfg.OutboxDir, res.Sent, res.Duplicates, res.DeadLettered, res.Pending)
	if fErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m Outbox 전송 중단: %v\n", fErr)
		return &exitError{code: 1, err: fErr}
	}
	return nil
}

func runSetupScheduleCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	if !opts.UserSchedule && os.Geteuid() != 0 {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", schedule.ErrRootRequired)
		return &exitError{code: 1, err: schedule.ErrRootRequired}
	}

	writePath, isSystem := config.ResolveAgentConfigPathForWrite(opts.AgentConfigPath, opts.UserSchedule)
	existingCfg, _, _ := config.LoadAgentConfig(writePath, !isSystem)

	cfg := existingCfg
	if opts.TargetID != "" {
		cfg.TargetID = opts.TargetID
	}
	if opts.PushURL != "" {
		cfg.PushURL = opts.PushURL
	}
	if opts.PushCACert != "" {
		cfg.CACertPath = config.ExpandPath(opts.PushCACert)
	}
	if len(opts.Tags) > 0 {
		cfg.Tags = opts.Tags
	}
	if opts.OutboxDir != "" {
		cfg.OutboxDir = config.ExpandPath(opts.OutboxDir)
	}
	if opts.HistoryDir != "" {
		cfg.HistoryDir = config.ExpandPath(opts.HistoryDir)
	}
	if opts.ScheduleInterval != "" {
		cfg.ScheduleInterval = opts.ScheduleInterval
	}
	if opts.ScheduleAt != "" {
		cfg.ScheduleAt = opts.ScheduleAt
	}
	if opts.RandomDelay != nil {
		cfg.RandomDelayMin = *opts.RandomDelay
	}
	if opts.Scheduler != "" {
		cfg.Scheduler = opts.Scheduler
	}
	if len(opts.CertDirs) > 0 {
		cfg.CertDirs = opts.CertDirs
	}
	if len(opts.SecretDirs) > 0 {
		cfg.SecretDirs = opts.SecretDirs
	}
	if opts.Offline {
		cfg.Offline = true
	}
	cfg.Normalize(!isSystem)

	if cfg.PushURL != "" {
		if _, _, _, uErr := ingest.ResolveEndpoints(cfg.PushURL); uErr != nil {
			_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", uErr)
			return &exitError{code: 1, err: uErr}
		}
	}

	rawKey, kErr := config.ResolvePushKey(opts.PushKey, opts.PushKeyFile, cfg)
	if kErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", kErr)
		return &exitError{code: 1, err: kErr}
	}
	if rawKey != "" {
		keyPath := cfg.KeyFile
		if keyPath == "" {
			keyPath = filepath.Join(filepath.Dir(writePath), "agent.key")
		}
		if err := config.SaveAgentKey(keyPath, rawKey); err != nil {
			_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
			return &exitError{code: 1, err: err}
		}
		cfg.KeyFile = keyPath
		cfg.KeyPrefix = config.ExtractKeyPrefix(rawKey)
	}

	if err := config.SaveAgentConfig(writePath, cfg, isSystem); err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
		return &exitError{code: 1, err: err}
	}

	backend, bErr := schedule.ParseBackend(cfg.Scheduler)
	if bErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", bErr)
		return &exitError{code: 1, err: bErr}
	}

	schedMgr := schedule.NewManager(deps.runner)
	st, sErr := schedMgr.Setup(ctx, schedule.Spec{
		Backend:         backend,
		UserScope:       opts.UserSchedule,
		Interval:        cfg.ScheduleInterval,
		At:              cfg.ScheduleAt,
		RandomDelayMin:  cfg.RandomDelayMin,
		AgentConfigPath: writePath,
		TargetID:        cfg.TargetID,
		Offline:         cfg.Offline,
	})
	if sErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 스케줄 등록 실패: %v\n", sErr)
		return &exitError{code: 1, err: sErr}
	}

	_, _ = fmt.Fprintf(stdout, "자동 보안 감사 스케줄 등록 완료\n  - 백엔드       : %s (%s)\n  - 실행 주기    : %s (기준 시각 %s, +랜덤 지연 최대 %d분)\n  - 설정 파일    : %s\n  - 등록 유닛    : %s\n",
		st.Backend, st.Scope, cfg.ScheduleInterval, cfg.ScheduleAt, cfg.RandomDelayMin, writePath, strings.Join(st.UnitPaths, ", "))
	if cfg.TargetID != "" || cfg.PushURL != "" {
		_, _ = fmt.Fprintf(stdout, "  - Target ID    : %s\n  - Push URL     : %s\n  - Agent Key    : %s (0600 분리 저장)\n",
			cfg.TargetID, cfg.PushURL, config.MaskAPIKey(rawKey))
	}

	if !opts.SkipPing && cfg.PushURL != "" && cfg.TargetID != "" && rawKey != "" {
		client, cErr := newIngestClientFromSettings(cfg, rawKey)
		if cErr == nil {
			spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
			spinner.Start("rec-api 사전 연결 테스트(Ping) 수행 중")
			pResp, pErr := client.Ping(ctx)
			spinner.Clear()
			if pErr != nil {
				_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 스케줄은 등록되었으나 사전 Ping 테스트에 실패했습니다: %v\n", pErr)
			} else {
				_, _ = fmt.Fprintf(stdout, "  - 연결 테스트  : ✓ OK (%s, status=%s, key_id=%s)\n", pResp.TargetName, pResp.Status, pResp.KeyID)
			}
		}
	}
	return nil
}

func runScheduleStatusCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	backend, err := schedule.ParseBackend(opts.Scheduler)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	schedMgr := schedule.NewManager(deps.runner)
	st, err := schedMgr.Status(ctx, backend, opts.UserSchedule, opts.AgentConfigPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 스케줄 상태 조회 실패: %v\n", err)
		return &exitError{code: 1, err: err}
	}

	if opts.Format == "json" {
		raw, _ := json.MarshalIndent(st, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(raw))
		return nil
	}

	stateText := "미등록"
	if st.Installed {
		if st.Active {
			stateText = "활성 (Active)"
		} else {
			stateText = "등록됨 (비활성)"
		}
	}
	nextRun := st.NextRunAt
	if nextRun == "" {
		nextRun = "-"
	}
	lastRun := st.LastRunAt
	if lastRun == "" {
		lastRun = "-"
	}
	keyDisp := "(미설정)"
	if st.KeyPrefix != "" {
		keyDisp = st.KeyPrefix + "••••••••"
	}
	_, _ = fmt.Fprintf(stdout, `[secaudit 자동 스케줄 및 플랫폼 연동 상태]
  - 스케줄 상태   : %s
  - 백엔드/스코프 : %s (%s)
  - 실행 주기     : %s (기준 시각 %s, +랜덤 지연 최대 %d분)
  - 다음 실행     : %s
  - 최근 실행     : %s (결과: %s)
  - 등록 유닛     : %s
  - 설정 파일     : %s
  - Target ID     : %s
  - Push URL      : %s
  - Agent Key     : %s
  - Outbox 스풀   : %s (대기=%d, 인증오류=%d, 격리=%d)
`,
		stateText, st.Backend, st.Scope, dashEmptyStr(st.ScheduleInterval), st.ScheduleAt, st.RandomDelayMin,
		nextRun, lastRun, dashEmptyStr(st.LastResult),
		dashEmptyStr(strings.Join(st.UnitPaths, ", ")),
		dashEmptyStr(st.AgentConfigPath),
		dashEmptyStr(st.TargetID), dashEmptyStr(st.PushURL), keyDisp,
		dashEmptyStr(st.OutboxDir), st.OutboxPending, st.OutboxAuthFailed, st.OutboxDeadLetter)
	return nil
}

func runRemoveScheduleCommand(ctx context.Context, opts *CLIOptions, stdout, stderr io.Writer, deps runtimeDeps) error {
	backend, err := schedule.ParseBackend(opts.Scheduler)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	schedMgr := schedule.NewManager(deps.runner)
	removed, err := schedMgr.Remove(ctx, backend, opts.UserSchedule)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 스케줄 제거 실패: %v\n", err)
		return &exitError{code: 1, err: err}
	}
	if len(removed) == 0 {
		_, _ = fmt.Fprintln(stdout, "제거할 등록된 스케줄이 없습니다.")
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "일일 보안 감사 스케줄 제거 완료:\n")
	for _, p := range removed {
		_, _ = fmt.Fprintf(stdout, "  - 제거됨: %s\n", p)
	}
	writePreservedAgentPaths(stdout, opts)
	return nil
}

type preservedAgentPaths struct {
	ConfigPath string
	KeyPath    string
	OutboxDir  string
}

func resolvePreservedAgentPaths(opts *CLIOptions) preservedAgentPaths {
	cfgPath, _ := config.ResolveAgentConfigPathForWrite(opts.AgentConfigPath, opts.UserSchedule)
	agentCfg, _, loadErr := config.LoadAgentConfig(cfgPath, opts.UserSchedule)
	if loadErr != nil {
		agentCfg = config.DefaultAgentConfig(opts.UserSchedule)
		agentCfg.Normalize(opts.UserSchedule)
	}
	if strings.TrimSpace(opts.OutboxDir) != "" {
		agentCfg.OutboxDir = config.ExpandPath(opts.OutboxDir)
	}
	return preservedAgentPaths{
		ConfigPath: cfgPath,
		KeyPath:    agentCfg.KeyFile,
		OutboxDir:  agentCfg.OutboxDir,
	}
}

func formatPreservedPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "-"
	}
	if _, err := os.Stat(trimmed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return trimmed + " (미생성)"
		}
	}
	return trimmed
}

func writePreservedAgentPaths(w io.Writer, opts *CLIOptions) {
	p := resolvePreservedAgentPaths(opts)
	_, _ = fmt.Fprintln(w, "  (참고: 에이전트 설정/키 파일은 보존되었습니다. 필요 시 수동 삭제하십시오.)")
	_, _ = fmt.Fprintf(w, "  - 보존됨 (설정)  : %s\n", formatPreservedPath(p.ConfigPath))
	_, _ = fmt.Fprintf(w, "  - 보존됨 (키)    : %s\n", formatPreservedPath(p.KeyPath))
	_, _ = fmt.Fprintf(w, "  - 보존됨 (Outbox): %s\n", formatPreservedPath(p.OutboxDir))
}

func runPushReportCommand(ctx context.Context, opts *CLIOptions, histStore *history.Store, stdout, stderr io.Writer, deps runtimeDeps) error {
	rep, loadedPath, err := histStore.Load(opts.PushReport)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 전송할 보고서 로드 실패: %v\n", err)
		return &exitError{code: 1, err: err}
	}
	ok, vErr := rep.VerifyIntegrity()
	if vErr != nil || !ok {
		errMsg := fmt.Errorf("보고서 SHA-256 무결성 검증에 실패했습니다 (%s)", loadedPath)
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", errMsg)
		return &exitError{code: 1, err: errMsg}
	}

	agentCfg, cfgPath, pushKey, err := resolveEffectiveAgentSettings(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
		return &exitError{code: 1, err: err}
	}
	if err := pushReportViaOutbox(ctx, rep, agentCfg, cfgPath, pushKey, opts, stderr, deps, false, true); err != nil {
		return &exitError{code: 1, err: err}
	}
	_, _ = fmt.Fprintf(stdout, "PUSH REPORT OK: report=%s target=%s source=%s\n", rep.Metadata.ReportID, agentCfg.TargetID, loadedPath)
	return nil
}

// pushReportViaOutbox는 보고서를 Outbox에 원자적 적재 후 rec-api로 Flush합니다.
// --offline 모드에서도 사내 폐쇄망 rec-api(push_url)가 설정되어 있으면 전송을 시도하며,
// 전송 자체를 생략하려면 --no-push 옵션을 사용합니다.
func pushReportViaOutbox(
	ctx context.Context,
	rep *audit.AuditReport,
	agentCfg config.AgentConfig,
	cfgPath string,
	pushKey string,
	opts *CLIOptions,
	stderr io.Writer,
	deps runtimeDeps,
	sendHeartbeat bool,
	strict bool,
) error {
	if opts.NoPush {
		_, _ = fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m --no-push 옵션으로 rec-api 전송을 생략했습니다.\n")
		return nil
	}
	if agentCfg.PushURL == "" || agentCfg.TargetID == "" {
		if strict {
			err := fmt.Errorf("--target-id 및 --push-url(또는 agent.json 설정)이 필요합니다")
			_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", err)
			return err
		}
		return nil
	}

	ob := ingest.NewOutbox(agentCfg.OutboxDir, agentCfg.OutboxRetentionDays, agentCfg.OutboxMaxItems)
	if spPath, eErr := ob.Enqueue(rep); eErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m Outbox 스풀 적재 실패: %v\n", eErr)
		if strict {
			return eErr
		}
	} else {
		debugLog(stderr, opts.Verbose, "outbox enqueued: %s", spPath)
	}

	if pushKey == "" {
		err := fmt.Errorf("연동 KEY가 없어 보고서를 Outbox(%s)에 보관했습니다", agentCfg.OutboxDir)
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m %v\n", err)
		if strict {
			return err
		}
		return nil
	}

	client, cErr := newIngestClientFromSettings(agentCfg, pushKey)
	if cErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m rec-api 클라이언트 초기화 실패 (Outbox 보관됨): %v\n", cErr)
		if strict {
			return cErr
		}
		return nil
	}

	spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
	spinner.Start("rec-api 보고서 전송 중 (Outbox Flush)")
	fRes, fErr := ob.Flush(ctx, client, spinner.UpdateLabel)
	spinner.Clear()
	for _, w := range fRes.Warnings {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 서버 경고: %s\n", w)
	}
	if fErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m rec-api 전송 실패 (Outbox 잔여 %d건, --flush-outbox 또는 다음 주기에 재전송): %v\n", fRes.Pending, fErr)
		if strict {
			return fErr
		}
		return nil
	}

	_, _ = fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m rec-api 전송 완료 (신규=%d, 중복=%d, 격리=%d, 잔여=%d)\n",
		fRes.Sent, fRes.Duplicates, fRes.DeadLettered, fRes.Pending)

	if sendHeartbeat {
		schedMgr := schedule.NewManager(deps.runner)
		schedSt, _ := schedMgr.Status(ctx, schedule.BackendAuto, opts.UserSchedule, cfgPath)
		machineID := ""
		if rep.Metadata.Agent != nil {
			machineID = rep.Metadata.Agent.MachineID
		}
		_, _ = client.SendHeartbeat(ctx, ingest.HeartbeatRequest{
			MachineID:     machineID,
			Hostname:      rep.Metadata.Hostname,
			ToolVersion:   Version,
			OutboxPending: fRes.Pending,
			NextRunAt:     schedSt.NextRunAt,
		})
	}
	return nil
}

func runDailyCommand(ctx context.Context, opts *CLIOptions, engine *audit.Engine, cfg config.Config, histStore *history.Store, stdout, stderr io.Writer, deps runtimeDeps) error {
	agentCfg, cfgPath, pushKey, err := resolveEffectiveAgentSettings(opts)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	if opts.HistoryDir == "" && agentCfg.HistoryDir != "" {
		histStore = history.NewStore(agentCfg.HistoryDir)
	}

	lockPath := resolveDailyLockPath(agentCfg.OutboxDir)
	unlock, lErr := acquirePIDLock(lockPath)
	if lErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m %v\n", lErr)
		return &exitError{code: 1, err: lErr}
	}
	defer unlock()

	onlineMode := !opts.Offline && !agentCfg.Offline
	workers := cfg.MaxWorkers
	if opts.Workers != nil {
		workers = *opts.Workers
	}

	certDirs := opts.CertDirs
	if len(certDirs) == 0 {
		certDirs = agentCfg.CertDirs
	}
	if len(certDirs) == 0 {
		certDirs = config.DefaultDailyCertDirs()
	}
	secretDirs := opts.SecretDirs
	if len(secretDirs) == 0 {
		secretDirs = agentCfg.SecretDirs
	}
	profiles := opts.Profiles
	if len(profiles) == 0 {
		profiles = []string{"all", "container"}
	}

	schedMode := strings.TrimSpace(os.Getenv(config.EnvScheduleMode))
	if schedMode == "" {
		schedMode = "daily_cli"
	}

	spinnerEnabled := !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY()
	spinner := NewStepSpinner(stderr, spinnerEnabled)
	spinner.Start("일일 전체 모듈 보안 감사(--daily) 초기화 중")

	rep, runErr := engine.Run(ctx, audit.Request{
		ScanAll:          true,
		Online:           onlineMode,
		Verbose:          opts.Verbose,
		MaxWorkers:       workers,
		CheckRestart:     true,
		DBPath:           engine.DefaultDBDir,
		DBStaleDays:      cfg.DBStaleDays,
		PolicyPath:       opts.PolicyPath,
		Profiles:         profiles,
		FIMCheck:         true,
		FIMBaselinePath:  config.ResolveDefaultFIMBaselinePath(),
		CertDirs:         certDirs,
		SecretDirs:       secretDirs,
		ScanPath:         opts.ScanPath,
		CheckContainers:  true,
		ScanTypeOverride: "daily_full",
		TargetID:         agentCfg.TargetID,
		ScheduleMode:     schedMode,
		Tags:             agentCfg.Tags,
	}, func(pev audit.ProgressEvent) {
		if pev.Label != "" {
			spinner.UpdateLabel(pev.Label)
		}
	})
	spinner.Clear()
	if runErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 일일 감사 실행 실패: %v\n", runErr)
		return &exitError{code: 1, err: runErr}
	}

	// 로컬 이력 자동 저장 및 보존 정리
	if savedPath, sErr := histStore.Save(rep); sErr != nil {
		_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 이력 저장 실패: %v\n", sErr)
	} else {
		_, _ = fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m 일일 이력 스냅샷 저장됨: %s\n", savedPath)
		if _, pErr := histStore.Prune(cfg.HistoryRetentionDays); pErr != nil {
			debugLog(stderr, opts.Verbose, "history prune warning: %v", pErr)
		}
	}

	// Outbox-First 기반 rec-api 전송 (--offline이어도 사내 rec-api 설정 시 전송, --no-push로 생략 가능)
	if pErr := pushReportViaOutbox(ctx, rep, agentCfg, cfgPath, pushKey, opts, stderr, deps, true, false); pErr != nil {
		debugLog(stderr, opts.Verbose, "daily push warning: %v", pErr)
	}

	if opts.OutputFile != "" || opts.Format != "" {
		if err := outputReport(stdout, stderr, rep, opts, deps); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "DAILY AUDIT DONE: report=%s host=%s total=%d action_required=%d kev=%d reboot=%t\n",
			rep.Metadata.ReportID, rep.Metadata.Hostname, rep.Summary.Total, rep.Summary.ActionRequired, rep.Summary.KEVCount, rep.Summary.RebootRequired)
	}

	if opts.NotifyWebhook != "" {
		wRes, wErr := notify.SendWebhook(ctx, rep, notify.WebhookOptions{
			URL:       opts.NotifyWebhook,
			StatePath: config.ResolveDefaultNotifyStatePath(),
		})
		if wErr != nil {
			_, _ = fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m Webhook 알림 실패: %v\n", wErr)
		} else {
			_, _ = fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m Webhook: %s\n", wRes.Reason)
		}
	}

	if rep.PolicyResult != nil && !rep.PolicyResult.Passed {
		return &exitError{code: 2, err: fmt.Errorf("정책 위반 %d건이 감지되었습니다 (%s)", len(rep.PolicyResult.Violations), strings.Join(rep.PolicyResult.Violations, "; "))}
	}
	if rep.MatchesFailThreshold(opts.FailOn) {
		return &exitError{code: 2, err: fmt.Errorf("--fail-on %s 임계치 이상의 미조치 취약점이 발견되었습니다", opts.FailOn)}
	}
	return nil
}

func resolveDailyLockPath(outboxDir string) string {
	base := outboxDir
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, ".daily.lock")
}

func acquirePIDLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("락 디렉토리 생성 실패: %w", err)
	}
	create := func() (*os.File, error) {
		return os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	f, err := create()
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if raw, rErr := os.ReadFile(lockPath); rErr == nil {
				pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
				if pErr == nil && pid > 0 && isProcessAlive(pid) {
					return nil, fmt.Errorf("이미 실행 중인 --daily 프로세스(PID %d)가 존재합니다 (%s)", pid, lockPath)
				}
			}
			// Stale lock 정리 후 재시도
			if rmErr := os.Remove(lockPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return nil, fmt.Errorf("만료된 락 파일 정리 실패 (%s): %w", lockPath, rmErr)
			}
			f, err = create()
		}
		if err != nil {
			return nil, fmt.Errorf("--daily 락 획득 실패 (%s): %w", lockPath, err)
		}
	}
	if _, wErr := fmt.Fprintf(f, "%d\n", os.Getpid()); wErr != nil {
		if clErr := f.Close(); clErr != nil {
			return nil, fmt.Errorf("락 파일 기록 실패(%v) 및 닫기 실패: %w", wErr, clErr)
		}
		return nil, fmt.Errorf("락 파일 PID 기록 실패: %w", wErr)
	}
	if clErr := f.Close(); clErr != nil {
		return nil, fmt.Errorf("락 파일 닫기 실패: %w", clErr)
	}
	return func() {
		if rmErr := os.Remove(lockPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return
		}
	}, nil
}

func isProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func dashEmptyStr(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
