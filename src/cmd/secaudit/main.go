// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit Hybrid CLI + TUI 메인 진입점 및 실행 모드 라우터
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/parkjunhong/secaudit/src/internal/aggregate"
	"github.com/parkjunhong/secaudit/src/internal/app"
	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/changelog"
	"github.com/parkjunhong/secaudit/src/internal/config"
	"github.com/parkjunhong/secaudit/src/internal/evidence"
	"github.com/parkjunhong/secaudit/src/internal/fim"
	"github.com/parkjunhong/secaudit/src/internal/fleet"
	"github.com/parkjunhong/secaudit/src/internal/history"
	"github.com/parkjunhong/secaudit/src/internal/notify"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
	"github.com/parkjunhong/secaudit/src/internal/report"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return 1
}

type runtimeDeps struct {
	isTTY       func() bool
	isStdoutTTY func() bool
	isStderrTTY func() bool
	runner      sysenv.CommandRunner
	runTUI      func(ctx context.Context, opts app.Options) error
}

func defaultRuntimeDeps() runtimeDeps {
	return runtimeDeps{
		isTTY:       defaultIsTTY,
		isStdoutTTY: func() bool { return isCharDevice(os.Stdout) },
		isStderrTTY: func() bool { return isCharDevice(os.Stderr) },
		runner:      sysenv.ExecRunner{},
		runTUI: func(ctx context.Context, opts app.Options) error {
			signal.Ignore(os.Interrupt)
			defer signal.Reset(os.Interrupt)
			application, err := app.NewApp(opts)
			if err != nil {
				return err
			}
			return application.Run(ctx)
		},
	}
}

func isCharDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func defaultIsTTY() bool {
	return isCharDevice(os.Stdin) && isCharDevice(os.Stdout)
}

func debugLog(w io.Writer, enabled bool, format string, args ...any) {
	if !enabled || w == nil {
		return
	}
	if _, err := fmt.Fprintf(w, "\033[1;34m[DEBUG]\033[0m "+format+"\n", args...); err != nil {
		return
	}
}

func runWithDeps(ctx context.Context, argv []string, stdout, stderr io.Writer, deps runtimeDeps) error {
	opts, err := ParseArgs(argv)
	if err != nil {
		if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %s\n도움말을 보려면 '%s --help'를 실행하세요.\n", err.Error(), config.AppName); wErr != nil {
			return &exitError{code: 1, err: err}
		}
		return &exitError{code: 1, err: err}
	}

	if opts.Help {
		WriteHelp(stdout)
		return nil
	}
	if opts.Version {
		if _, err := fmt.Fprintln(stdout, FormatVersionTitle()); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	cfgMgr := config.NewManager(opts.ConfigPath)
	cfg := cfgMgr.Get()
	histDir := cfg.HistoryDir
	if opts.HistoryDir != "" {
		histDir = config.ExpandPath(opts.HistoryDir)
	}
	histStore := history.NewStore(histDir)
	workers := cfg.MaxWorkers
	if opts.Workers != nil {
		workers = *opts.Workers
	}
	onlineMode := !opts.Offline
	dbDir := cfg.OfflineDBDir
	if opts.DBPath != "" {
		dbDir = config.ExpandPath(opts.DBPath)
	}
	engine := audit.NewEngine(deps.runner, Version)
	engine.DefaultDBDir = dbDir

	debugLog(stderr, opts.Verbose, "config=%s history=%s db=%s online=%t workers=%d", cfgMgr.ConfigPath(), histDir, dbDir, onlineMode, workers)

	// 0.0) 중앙 플랫폼 연동 및 스케줄 관리 명령
	if opts.SetupSchedule {
		return runSetupScheduleCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.ScheduleStatus {
		return runScheduleStatusCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.RemoveSchedule {
		return runRemoveScheduleCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.Ping {
		return runPingCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.Heartbeat {
		return runHeartbeatCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.FlushOutbox {
		return runFlushOutboxCommand(ctx, opts, stdout, stderr, deps)
	}
	if opts.PushReport != "" {
		return runPushReportCommand(ctx, opts, histStore, stdout, stderr, deps)
	}
	if opts.Daily {
		return runDailyCommand(ctx, opts, engine, cfg, histStore, stdout, stderr, deps)
	}

	// 0) 오프라인 취약점 DB 관리 명령 (--db-sync / --db-export / --db-import)
	if opts.DBSync {
		if opts.Offline {
			return &exitError{code: 1, err: fmt.Errorf("--db-sync 옵션은 --offline 모드와 함께 사용할 수 없습니다")}
		}
		spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
		spinner.Start("오프라인 취약점 DB 동기화 중")
		m, sErr := offlinedb.Sync(ctx, dbDir, offlinedb.SyncOptions{
			UserAgent:  "secaudit/" + Version,
			OnProgress: spinner.UpdateLabel,
		})
		spinner.Clear()
		if sErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 오프라인 DB 동기화 실패: %v\n", sErr); wErr != nil {
				return &exitError{code: 1, err: sErr}
			}
			return &exitError{code: 1, err: sErr}
		}
		if _, err := fmt.Fprintf(stdout, "오프라인 취약점 DB 동기화 완료 (%s)\n  - 소스: %v\n  - 레코드: %v\n", dbDir, m.Sources, m.RecordCounts); err != nil {
			return &exitError{code: 1, err: err}
		}
		for _, w := range m.Warnings {
			if _, err := fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m %s\n", w); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		return nil
	}
	if opts.DBImportPath != "" {
		spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
		spinner.Start("오프라인 취약점 DB 번들 검증 및 등록 중")
		m, iErr := offlinedb.NewStore(dbDir).ImportBundle(opts.DBImportPath)
		spinner.Clear()
		if iErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 오프라인 DB 반입 실패: %v\n", iErr); wErr != nil {
				return &exitError{code: 1, err: iErr}
			}
			return &exitError{code: 1, err: iErr}
		}
		if _, err := fmt.Fprintf(stdout, "오프라인 취약점 DB 반입 완료 (%s)\n  - 빌드 시각: %s\n  - 레코드: %v\n", dbDir, m.BuiltAt.Format("2006-01-02 15:04:05 UTC"), m.RecordCounts); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}
	if opts.DBExportPath != "" {
		spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
		spinner.Start("오프라인 취약점 DB 번들 패키징 중")
		sum, eErr := offlinedb.NewStore(dbDir).ExportBundle(opts.DBExportPath)
		spinner.Clear()
		if eErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 오프라인 DB 번들 생성 실패: %v\n", eErr); wErr != nil {
				return &exitError{code: 1, err: eErr}
			}
			return &exitError{code: 1, err: eErr}
		}
		if _, err := fmt.Fprintf(stdout, "오프라인 취약점 DB 번들 생성 완료: %s\n  - SHA-256: %s\n  - 체크섬 파일: %s.sha256\n", opts.DBExportPath, sum, opts.DBExportPath); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	// 0.05) FIM 기준선 스냅샷 초기화 (--fim-init)
	if len(opts.FIMInitDirs) > 0 {
		blPath := config.ResolveDefaultFIMBaselinePath()
		bl, fErr := fim.InitBaseline(blPath, opts.FIMInitDirs)
		if fErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m FIM 기준선 생성 실패: %v\n", fErr); wErr != nil {
				return &exitError{code: 1, err: fErr}
			}
			return &exitError{code: 1, err: fErr}
		}
		if _, err := fmt.Fprintf(stdout, "FIM 기준선 스냅샷 생성 완료 (%s, 파일 %d개)\n", blPath, len(bl.Files)); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	// 0.1) Ed25519 키쌍 생성 (--keygen)
	if opts.KeygenPath != "" {
		pubPath, keyID, kErr := evidence.GenerateKeyPair(opts.KeygenPath)
		if kErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 키 생성 실패: %v\n", kErr); wErr != nil {
				return &exitError{code: 1, err: kErr}
			}
			return &exitError{code: 1, err: kErr}
		}
		if _, err := fmt.Fprintf(stdout, "Ed25519 키쌍 생성 완료\n  - 개인키 (0600): %s\n  - 공개키 (0644): %s\n  - Key ID       : %s\n", opts.KeygenPath, pubPath, keyID); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	// 0.2) 감사 보고서 무결성 및 Ed25519 서명 검증 (--verify-report --pubkey)
	if opts.VerifyReport != "" {
		rep, _, lErr := histStore.Load(opts.VerifyReport)
		if lErr != nil {
			return &exitError{code: 1, err: fmt.Errorf("검증 대상 보고서 로드 실패: %w", lErr)}
		}
		detached := ""
		if _, sErr := os.Stat(opts.VerifyReport + ".sig"); sErr == nil {
			detached = opts.VerifyReport + ".sig"
		}
		if vErr := evidence.VerifyReport(rep, opts.PubKeyPath, detached); vErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[FAIL]\033[0m %v\n", vErr); wErr != nil {
				return &exitError{code: 1, err: vErr}
			}
			return &exitError{code: 1, err: vErr}
		}
		if _, err := fmt.Fprintf(stdout, "VERIFIED (OK): %s (ReportID=%s, KeyID=%s)\n", opts.VerifyReport, rep.Metadata.ReportID, rep.Integrity.KeyID); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	// 0.3) 다중 호스트 JSON 통합 분석 (--aggregate)
	if opts.AggregateDir != "" {
		fleetRep, aErr := aggregate.LoadAndAggregate(opts.AggregateDir, 20)
		if aErr != nil {
			return &exitError{code: 1, err: aErr}
		}
		fmtName := opts.Format
		if fmtName == "" {
			fmtName = "txt"
		}
		if err := aggregate.Export(stdout, fleetRep, fmtName); err != nil {
			return &exitError{code: 1, err: err}
		}
		if opts.OutputFile != "" {
			if err := aggregate.ExportToFile(opts.OutputFile, fleetRep, opts.Format); err != nil {
				return &exitError{code: 1, err: err}
			}
			if _, err := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m 통합 보고서 저장됨: %s\n", opts.OutputFile); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		return nil
	}

	// 0.4) Agentless SSH Fleet 일괄 감사 (--inventory)
	if opts.InventoryPath != "" {
		inv, iErr := fleet.LoadInventory(opts.InventoryPath)
		if iErr != nil {
			return &exitError{code: 1, err: iErr}
		}
		var remoteArgs []string
		if opts.CheckRestart {
			remoteArgs = append(remoteArgs, "--check-restart")
		}
		if len(opts.Profiles) > 0 {
			remoteArgs = append(remoteArgs, "--profile", strings.Join(opts.Profiles, ","))
		}
		spinner := NewStepSpinner(stderr, !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY())
		spinner.Start("Agentless SSH Fleet 감사 초기화 중")
		fRes, fErr := fleet.Run(ctx, deps.runner, inv, workers, remoteArgs, spinner.UpdateLabel)
		spinner.Clear()
		if fErr != nil {
			return &exitError{code: 1, err: fErr}
		}
		defer func() {
			if rmErr := os.RemoveAll(fRes.CollectDir); rmErr != nil {
				debugLog(stderr, opts.Verbose, "fleet temp cleanup warning: %v", rmErr)
			}
		}()
		fmtName := opts.Format
		if fmtName == "" {
			fmtName = "txt"
		}
		if err := aggregate.Export(stdout, fRes.Report, fmtName); err != nil {
			return &exitError{code: 1, err: err}
		}
		if opts.OutputFile != "" {
			if err := aggregate.ExportToFile(opts.OutputFile, fRes.Report, opts.Format); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		for _, fail := range fRes.FailedHosts {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 원격 호스트 수집 실패 (%s): %s\n", fail.Host, fail.Reason); wErr != nil {
				return &exitError{code: 1, err: wErr}
			}
		}
		return nil
	}

	// 1) --show-changelog 단독 모드 (기존 patch-info 100% 호환)
	if opts.ShowChangelog {
		osInfo := sysenv.DetectOS(ctx, deps.runner)
		for _, pkg := range opts.TargetPackages {
			if _, err := fmt.Fprintf(stdout, "================================================================================\n 📄 패키지 전체 체인지로그: %s\n================================================================================\n", pkg); err != nil {
				return &exitError{code: 1, err: err}
			}
			cl, _ := changelog.Fetch(ctx, deps.runner, pkg, osInfo.PkgMgr, onlineMode)
			if cl == "" {
				cl = "(체인지로그를 찾을 수 없습니다)"
			}
			if _, err := fmt.Fprintf(stdout, "%s\n\n", cl); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		return nil
	}

	// 2) --history 이력 목록 출력
	if opts.ListHistory {
		entries, err := histStore.List()
		if err != nil {
			return &exitError{code: 1, err: err}
		}
		if len(entries) == 0 {
			if _, err := fmt.Fprintln(stdout, "저장된 감사 이력이 없습니다."); err != nil {
				return &exitError{code: 1, err: err}
			}
			return nil
		}
		if _, err := fmt.Fprintf(stdout, "%-24s  %-19s  %-16s  %-10s  %-7s  %s\n", "REPORT ID", "SCANNED AT", "HOST", "TYPE", "TOT/ACT", "SHA256"); err != nil {
			return &exitError{code: 1, err: err}
		}
		for _, e := range entries {
			hShort := e.SHA256
			if len(hShort) > 12 {
				hShort = hShort[:12]
			}
			if _, err := fmt.Fprintf(stdout, "%-24s  %-19s  %-16s  %-10s  %3d/%-3d  %s\n",
				e.ReportID, e.ScannedAt.Local().Format("2006-01-02 15:04:05"), e.Hostname, e.ScanType, e.Total, e.ActionRequired, hShort); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		return nil
	}

	// 3) --diff 두 보고서 비교
	if opts.DiffOld != "" && opts.DiffNew != "" {
		oldRep, _, err := histStore.Load(opts.DiffOld)
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("기준 보고서 로드 실패: %w", err)}
		}
		newRep, _, err := histStore.Load(opts.DiffNew)
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("비교 보고서 로드 실패: %w", err)}
		}
		diff := audit.CompareReports(oldRep, newRep)
		if _, err := io.WriteString(stdout, report.FormatDiffText(diff)); err != nil {
			return &exitError{code: 1, err: err}
		}
		return nil
	}

	// 4) --view 저장된 JSON 보고서 열람
	if opts.ViewTarget != "" {
		rep, loadedPath, err := histStore.Load(opts.ViewTarget)
		if err != nil {
			return &exitError{code: 1, err: err}
		}
		ok, _ := rep.VerifyIntegrity()
		if !ok {
			if _, err := fmt.Fprintln(stderr, "\033[1;33m[WARN]\033[0m 보고서의 SHA-256 무결성 해시가 본문과 일치하지 않습니다."); err != nil {
				return &exitError{code: 1, err: err}
			}
		}
		if opts.TUI || (opts.Format == "" && opts.OutputFile == "" && deps.isTTY != nil && deps.isTTY()) {
			return deps.runTUI(ctx, app.Options{
				Engine:          engine,
				ConfigManager:   cfgMgr,
				HistoryStore:    histStore,
				InitialReport:   rep,
				InitialPath:     loadedPath,
				VersionTitle:    FormatVersionTitle(),
				ShortTitle:      fmt.Sprintf("%s %s", config.AppName, Version),
				OnlineMode:      onlineMode,
				BridgePort:      opts.BridgePort,
				BridgeSocket:    opts.BridgeSocket,
				AgentConfigPath: opts.AgentConfigPath,
			})
		}
		return outputReport(stdout, stderr, rep, opts, deps)
	}

	// 5) 인자 없이 실행하거나 --tui만 지정한 경우: Interactive TUI 워크벤치 기동
	if !opts.HasHeadlessQuery() {
		if deps.isTTY == nil || !deps.isTTY() {
			WriteHelp(stderr)
			return &exitError{code: 1, err: ErrNotTTY}
		}
		return deps.runTUI(ctx, app.Options{
			Engine:          engine,
			ConfigManager:   cfgMgr,
			HistoryStore:    histStore,
			VersionTitle:    FormatVersionTitle(),
			ShortTitle:      fmt.Sprintf("%s %s", config.AppName, Version),
			OnlineMode:      onlineMode,
			BridgePort:      opts.BridgePort,
			BridgeSocket:    opts.BridgeSocket,
			AgentConfigPath: opts.AgentConfigPath,
		})
	}

	// 6) Headless 감사 실행 (--scan / --package / --oss-number)
	wantPush := (opts.Push || opts.PushURL != "") && !opts.NoPush
	var pushAgentCfg config.AgentConfig
	var pushCfgPath, pushKey string
	if wantPush {
		var pErr error
		pushAgentCfg, pushCfgPath, pushKey, pErr = resolveEffectiveAgentSettings(opts)
		if pErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m %v\n", pErr); wErr != nil {
				return &exitError{code: 1, err: pErr}
			}
			return &exitError{code: 1, err: pErr}
		}
	}

	spinnerEnabled := !opts.Verbose && deps.isStderrTTY != nil && deps.isStderrTTY()
	spinner := NewStepSpinner(stderr, spinnerEnabled)
	spinner.Start("보안 감사 초기화 중")

	rep, runErr := engine.Run(ctx, audit.Request{
		TargetPackages:  opts.TargetPackages,
		OSSNumbers:      opts.OSSNumbers,
		ScanAll:         opts.ScanAll,
		Online:          onlineMode,
		Verbose:         opts.Verbose,
		MaxWorkers:      workers,
		CheckRestart:    opts.CheckRestart,
		DBPath:          dbDir,
		DBStaleDays:     cfg.DBStaleDays,
		PolicyPath:      opts.PolicyPath,
		Profiles:        opts.Profiles,
		FIMCheck:        opts.FIMCheck,
		FIMBaselinePath: config.ResolveDefaultFIMBaselinePath(),
		CertDirs:        opts.CertDirs,
		SecretDirs:      opts.SecretDirs,
		ScanPath:        opts.ScanPath,
		CheckContainers: opts.CheckContainers,
		TargetID:        pushAgentCfg.TargetID,
		ScheduleMode:    "manual",
		Tags:            pushAgentCfg.Tags,
	}, func(pev audit.ProgressEvent) {
		if pev.Label != "" {
			spinner.UpdateLabel(pev.Label)
		}
	})
	spinner.Clear()
	if runErr != nil {
		if _, err := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 감사 실행 실패: %v\n", runErr); err != nil {
			return &exitError{code: 1, err: runErr}
		}
		return &exitError{code: 1, err: runErr}
	}

	savedPath := ""
	if opts.SaveHistory {
		p, sErr := histStore.Save(rep)
		if sErr != nil {
			if _, err := fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m 이력 저장 실패: %v\n", sErr); err != nil {
				return &exitError{code: 1, err: sErr}
			}
		} else {
			savedPath = p
			if _, err := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m 이력 스냅샷 저장됨: %s\n", p); err != nil {
				return &exitError{code: 1, err: err}
			}
			if _, pErr := histStore.Prune(cfg.HistoryRetentionDays); pErr != nil {
				debugLog(stderr, opts.Verbose, "history prune warning: %v", pErr)
			}
		}
	}

	// --tui가 함께 지정된 경우 결과를 TUI로 바로 오픈
	if opts.TUI {
		if deps.isTTY == nil || !deps.isTTY() {
			return &exitError{code: 1, err: ErrNotTTY}
		}
		return deps.runTUI(ctx, app.Options{
			Engine:          engine,
			ConfigManager:   cfgMgr,
			HistoryStore:    histStore,
			InitialReport:   rep,
			InitialPath:     savedPath,
			VersionTitle:    FormatVersionTitle(),
			ShortTitle:      fmt.Sprintf("%s %s", config.AppName, Version),
			OnlineMode:      onlineMode,
			BridgePort:      opts.BridgePort,
			BridgeSocket:    opts.BridgeSocket,
			AgentConfigPath: opts.AgentConfigPath,
		})
	}

	if opts.SignKeyPath != "" {
		sig, sErr := evidence.SignReport(rep, opts.SignKeyPath)
		if sErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 보고서 서명 실패: %v\n", sErr); wErr != nil {
				return &exitError{code: 1, err: sErr}
			}
			return &exitError{code: 1, err: sErr}
		}
		if opts.OutputFile != "" {
			if wErr := os.WriteFile(opts.OutputFile+".sig", []byte(sig+"\n"), 0o644); wErr != nil {
				return &exitError{code: 1, err: wErr}
			}
		}
		if _, err := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m Ed25519 서명 완료 (KeyID=%s)\n", rep.Integrity.KeyID); err != nil {
			return &exitError{code: 1, err: err}
		}
	}

	if opts.BundleEvidence != "" {
		bSum, bErr := evidence.BundleEvidence(opts.BundleEvidence, rep, opts.SignKeyPath)
		if bErr != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 증적 번들 생성 실패: %v\n", bErr); wErr != nil {
				return &exitError{code: 1, err: bErr}
			}
			return &exitError{code: 1, err: bErr}
		}
		if _, err := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m 감사 증적 패키지 생성됨: %s (SHA-256: %s)\n", opts.BundleEvidence, bSum); err != nil {
			return &exitError{code: 1, err: err}
		}
	}

	if err := outputReport(stdout, stderr, rep, opts, deps); err != nil {
		return err
	}

	if wantPush {
		if pErr := pushReportViaOutbox(ctx, rep, pushAgentCfg, pushCfgPath, pushKey, opts, stderr, deps, false, true); pErr != nil {
			return &exitError{code: 1, err: pErr}
		}
	}

	if opts.NotifyWebhook != "" {
		wRes, wErr := notify.SendWebhook(ctx, rep, notify.WebhookOptions{
			URL:       opts.NotifyWebhook,
			StatePath: config.ResolveDefaultNotifyStatePath(),
		})
		if wErr != nil {
			if _, pErr := fmt.Fprintf(stderr, "\033[1;33m[WARN]\033[0m Webhook 알림 실패: %v\n", wErr); pErr != nil {
				return &exitError{code: 1, err: wErr}
			}
		} else {
			if _, pErr := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m Webhook: %s\n", wRes.Reason); pErr != nil {
				return &exitError{code: 1, err: pErr}
			}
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

func outputReport(stdout, stderr io.Writer, rep *audit.AuditReport, opts *CLIOptions, deps runtimeDeps) error {
	useColor := deps.isStdoutTTY != nil && deps.isStdoutTTY()
	consoleFmt := opts.Format
	if consoleFmt == "" {
		consoleFmt = "txt"
	}

	if err := report.Export(stdout, rep, consoleFmt, report.ExportOptions{
		UseColor: useColor,
		Verbose:  opts.Verbose,
	}); err != nil {
		return &exitError{code: 1, err: err}
	}

	if opts.OutputFile != "" {
		fileFmt := opts.Format
		if fileFmt == "" {
			fileFmt = report.DetectFormatFromPath(opts.OutputFile)
			if fileFmt == "" {
				fileFmt = "txt"
			}
		}
		if err := report.ExportToFile(opts.OutputFile, rep, fileFmt, report.ExportOptions{Verbose: opts.Verbose}); err != nil {
			if _, wErr := fmt.Fprintf(stderr, "\033[1;31m[ERROR]\033[0m 보고서 파일 저장 실패: %v\n", err); wErr != nil {
				return &exitError{code: 1, err: err}
			}
			return &exitError{code: 1, err: err}
		}
		if _, err := fmt.Fprintf(stderr, "\033[1;32m[INFO]\033[0m 감사 보고서가 파일로 저장되었습니다 (%s): %s\n", fileFmt, opts.OutputFile); err != nil {
			return &exitError{code: 1, err: err}
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := runWithDeps(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultRuntimeDeps())
	stop()
	os.Exit(exitCode(err))
}
