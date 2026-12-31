// =======================================
// @author : parkjunhong77@gmail.com
// @title : secaudit CLI 파서 및 실행 모드 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/audit"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func TestParseArgs_PatchInfoCompatAndExtensions(t *testing.T) {
	opts, err := ParseArgs([]string{
		"--package", "nginx", "openssl,curl",
		"--oss-number", "usn-6900-1,RHSA-2024:1234", "cve-2024-5535",
		"--offline",
		"--format", "html",
		"--output", "/tmp/report.html",
		"--save",
		"--fail-on", "high",
		"--workers", "6",
	})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}
	if len(opts.TargetPackages) != 3 || opts.TargetPackages[0] != "nginx" || opts.TargetPackages[2] != "curl" {
		t.Errorf("TargetPackages = %v", opts.TargetPackages)
	}
	if len(opts.OSSNumbers) != 3 || opts.OSSNumbers[0] != "USN-6900-1" || opts.OSSNumbers[2] != "CVE-2024-5535" {
		t.Errorf("OSSNumbers = %v", opts.OSSNumbers)
	}
	if !opts.Offline || opts.Format != "html" || opts.FailOn != "high" || opts.Workers == nil || *opts.Workers != 6 {
		t.Errorf("unexpected opts: %+v", opts)
	}
}

func TestParseArgs_RejectsShortOptionAndInvalidValues(t *testing.T) {
	if _, err := ParseArgs([]string{"-h"}); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("expected ErrInvalidOption for -h, got %v", err)
	}
	if _, err := ParseArgs([]string{"--show-changelog"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Errorf("expected ErrInvalidOptionValue for --show-changelog without --package, got %v", err)
	}
	if _, err := ParseArgs([]string{"--format", "xml"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Errorf("expected ErrInvalidOptionValue for unsupported format, got %v", err)
	}
	if _, err := ParseArgs([]string{"--fail-on", "extreme"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Errorf("expected ErrInvalidOptionValue for invalid fail-on, got %v", err)
	}
}

func TestRunWithDeps_HelpAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := defaultRuntimeDeps()
	deps.isTTY = func() bool { return false }

	if err := runWithDeps(context.Background(), []string{"--version"}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if !strings.Contains(out.String(), "secaudit") {
		t.Errorf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := runWithDeps(context.Background(), []string{"--help"}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	if !strings.Contains(out.String(), "--oss-number") || !strings.Contains(out.String(), "--scan") {
		t.Errorf("help text missing expected options")
	}
}

func TestParseArgs_Phase2AOptions(t *testing.T) {
	opts, err := ParseArgs([]string{
		"--db-sync",
		"--db-export", "/tmp/db.tar.gz",
		"--db-import", "/tmp/db.tar.gz",
		"--db-path", "/opt/secaudit/db",
		"--check-restart",
	})
	if err != nil {
		t.Fatalf("ParseArgs Phase 2A failed: %v", err)
	}
	if !opts.DBSync || !opts.CheckRestart || opts.DBExportPath != "/tmp/db.tar.gz" || opts.DBImportPath != "/tmp/db.tar.gz" || opts.DBPath != "/opt/secaudit/db" {
		t.Fatalf("unexpected Phase 2A opts: %+v", opts)
	}
	if !opts.HasHeadlessQuery() {
		t.Fatalf("expected HasHeadlessQuery true for Phase 2A options")
	}
}

func TestParseArgs_Phase2BOptions(t *testing.T) {
	if _, err := ParseArgs([]string{"--verify-report", "rep.json"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue when --pubkey missing, got %v", err)
	}
	opts, err := ParseArgs([]string{
		"--policy", "policy.yaml",
		"--keygen", "audit.key",
		"--sign", "audit.key",
		"--verify-report", "rep.json",
		"--pubkey", "audit.key.pub",
		"--bundle-evidence", "ev.tar.gz",
		"--aggregate", "./reports",
	})
	if err != nil {
		t.Fatalf("ParseArgs Phase 2B failed: %v", err)
	}
	if opts.PolicyPath != "policy.yaml" || opts.KeygenPath != "audit.key" || opts.SignKeyPath != "audit.key" ||
		opts.VerifyReport != "rep.json" || opts.PubKeyPath != "audit.key.pub" ||
		opts.BundleEvidence != "ev.tar.gz" || opts.AggregateDir != "./reports" {
		t.Fatalf("unexpected Phase 2B opts: %+v", opts)
	}
}

func TestParseArgs_PlatformAndScheduleOptions(t *testing.T) {
	opts, err := ParseArgs([]string{
		"--setup-schedule",
		"--target-id", "tgt_01J8K9M2N3P4Q5R6S7T8",
		"--push-url", "https://sec-api.example.com/api/v1/ingest/reports",
		"--push-key", "sa_live_9a4f8c2e1b7d",
		"--interval", "6H",
		"--at", "03:00",
		"--random-delay", "20",
		"--scheduler", "systemd",
		"--tags", "prod,web",
		"--user-schedule",
		"--skip-ping",
	})
	if err != nil {
		t.Fatalf("ParseArgs platform options failed: %v", err)
	}
	if !opts.SetupSchedule || opts.TargetID != "tgt_01J8K9M2N3P4Q5R6S7T8" ||
		opts.ScheduleInterval != "6h" || opts.ScheduleAt != "03:00" || opts.RandomDelay == nil || *opts.RandomDelay != 20 ||
		opts.Scheduler != "systemd" || len(opts.Tags) != 2 || !opts.UserSchedule || !opts.SkipPing {
		t.Fatalf("unexpected platform opts: %+v", opts)
	}
	if !opts.HasHeadlessQuery() {
		t.Fatal("expected HasHeadlessQuery true for --setup-schedule")
	}

	// --interval=30m 등호 형식 검증
	if ivOpts, err := ParseArgs([]string{"--interval=30m"}); err != nil || ivOpts.ScheduleInterval != "30m" {
		t.Fatalf("expected --interval=30m parsed, opts=%+v err=%v", ivOpts, err)
	}

	// 잘못된 주기·시각 및 Short Option 거부 검증
	for _, bad := range []string{"0m", "1.5h", "24x", "999d"} {
		if _, err := ParseArgs([]string{"--interval", bad}); !errors.Is(err, ErrInvalidOptionValue) {
			t.Fatalf("expected ErrInvalidOptionValue for --interval %s, got %v", bad, err)
		}
	}
	if _, err := ParseArgs([]string{"--interval=-5m"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue for --interval=-5m, got %v", err)
	}
	if _, err := ParseArgs([]string{"--at", "25:99"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue for invalid --at, got %v", err)
	}
	if _, err := ParseArgs([]string{"--scheduler", "invalid"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue for invalid --scheduler, got %v", err)
	}
	if _, err := ParseArgs([]string{"-d"}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for -d, got %v", err)
	}
}

func TestRunWithDeps_PingAndScheduleStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ingest/ping" && r.Header.Get("X-Target-ID") == "tgt_01" && r.Header.Get("X-Agent-Key") == "sa_live_ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"target_id":"tgt_01","target_name":"web-01","key_id":"key_1","status":"active"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"INVALID_AGENT_KEY","message":"bad"}}`))
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	deps := defaultRuntimeDeps()
	deps.isTTY = func() bool { return false }
	deps.isStderrTTY = func() bool { return false }

	if err := runWithDeps(context.Background(), []string{
		"--ping",
		"--target-id", "tgt_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_ok",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--ping failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "PING OK") || !strings.Contains(out.String(), "web-01") {
		t.Fatalf("unexpected ping output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	tmpAgentCfg := filepath.Join(t.TempDir(), "agent.json")
	if err := runWithDeps(context.Background(), []string{
		"--schedule-status",
		"--user-schedule",
		"--agent-config", tmpAgentCfg,
		"--format", "json",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--schedule-status json failed: %v", err)
	}
	if !strings.Contains(out.String(), `"scope": "user"`) || !strings.Contains(out.String(), `"schedule_interval": "1d"`) {
		t.Fatalf("unexpected schedule-status json: %q", out.String())
	}
}

type noopCLIRunner struct{}

func (noopCLIRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	switch name {
	case "uname":
		return sysenv.CmdResult{Stdout: "Linux 6.12.0-test x86_64\n", ExitCode: 0}
	case "rpm":
		if len(args) > 0 && args[0] == "-qa" {
			return sysenv.CmdResult{Stdout: "openssl\t3.2.2-1\tx86_64\n", ExitCode: 0}
		}
		return sysenv.CmdResult{ExitCode: 0}
	case "dnf":
		return sysenv.CmdResult{Stdout: "", ExitCode: 0}
	case "dpkg-query":
		return sysenv.CmdResult{Stdout: "openssl\topenssl\t3.2.2-1\tamd64\tinstall ok installed\n", ExitCode: 0}
	case "apt-get":
		return sysenv.CmdResult{Stdout: "", ExitCode: 0}
	}
	return sysenv.CmdResult{ExitCode: 1}
}

func (noopCLIRunner) LookPath(file string) (string, error) {
	switch file {
	case "rpm", "dnf", "dpkg-query", "apt-get":
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("not found")
}

func TestRunWithDeps_DailyEndToEndWithMockRecAPI(t *testing.T) {
	var gotReports, gotHeartbeats atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Target-ID") != "tgt_daily_01" || r.Header.Get("X-Agent-Key") != "sa_live_dailykey" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/ingest/reports":
			if r.Header.Get("Content-Encoding") != "gzip" || r.Header.Get("X-Idempotency-Key") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gzr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = gzr.Close() }()
			raw, _ := io.ReadAll(gzr)
			var rep audit.AuditReport
			if err := json.Unmarshal(raw, &rep); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if rep.Metadata.SchemaVersion != "2.1" || rep.Metadata.ScanType != "daily_full" || rep.Metadata.Agent == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if ok, vErr := rep.VerifyIntegrity(); vErr != nil || !ok {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			gotReports.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"report_id":"` + rep.Metadata.ReportID + `","target_id":"tgt_daily_01","verified_sha256":true,"duplicate":false}}`))
		case "/api/v1/ingest/heartbeat":
			gotHeartbeats.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"status":"ok","server_time":"2026-12-28T03:05:00Z"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	var out, errBuf bytes.Buffer
	deps := defaultRuntimeDeps()
	deps.isTTY = func() bool { return false }
	deps.isStderrTTY = func() bool { return false }
	deps.runner = noopCLIRunner{}

	err := runWithDeps(context.Background(), []string{
		"--daily",
		"--target-id", "tgt_daily_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_dailykey",
		"--tags", "prod,api",
		"--outbox-dir", filepath.Join(tmp, "outbox"),
		"--history-dir", filepath.Join(tmp, "history"),
		"--agent-config", filepath.Join(tmp, "agent.json"),
		"--user-schedule",
	}, &out, &errBuf, deps)
	if err != nil {
		t.Fatalf("--daily e2e failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "DAILY AUDIT DONE") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	if gotReports.Load() != 1 || gotHeartbeats.Load() != 1 {
		t.Fatalf("expected 1 report and 1 heartbeat, got reports=%d heartbeats=%d (stderr=%s)",
			gotReports.Load(), gotHeartbeats.Load(), errBuf.String())
	}
}

func TestRunWithDeps_ManualPush_PushReport_And_OfflineInternalPush(t *testing.T) {
	var gotManual, gotPushRep, gotOfflineDaily atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ingest/heartbeat" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"status":"ok"}}`))
			return
		}
		if r.URL.Path != "/api/v1/ingest/reports" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gzr, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer func() {
			if clErr := gzr.Close(); clErr != nil {
				return
			}
		}()
		raw, _ := io.ReadAll(gzr)
		var rep audit.AuditReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if ok, vErr := rep.VerifyIntegrity(); vErr != nil || !ok {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		switch {
		case rep.Metadata.ScanType == "full-scan" && rep.Metadata.Agent != nil && rep.Metadata.Agent.ScheduleMode == "manual":
			gotManual.Add(1)
		case rep.Metadata.ReportID == "20261229-saved-001":
			gotPushRep.Add(1)
		case rep.Metadata.ScanType == "daily_full" && rep.Metadata.Mode == "offline":
			gotOfflineDaily.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"report_id":"` + rep.Metadata.ReportID + `","verified_sha256":true}}`))
	}))
	defer srv.Close()

	// --push 와 --no-push 동시 사용 거부
	if _, err := ParseArgs([]string{"--scan", "--push", "--no-push"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue for --push + --no-push, got %v", err)
	}

	tmp := t.TempDir()
	deps := defaultRuntimeDeps()
	deps.isTTY = func() bool { return false }
	deps.isStderrTTY = func() bool { return false }
	deps.runner = noopCLIRunner{}

	// 1) 수동 --scan --push 전송 검증
	var out, errBuf bytes.Buffer
	if err := runWithDeps(context.Background(), []string{
		"--scan", "--offline", "--push",
		"--target-id", "tgt_manual_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_manualkey",
		"--outbox-dir", filepath.Join(tmp, "outbox1"),
		"--agent-config", filepath.Join(tmp, "agent1.json"),
		"--user-schedule",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--scan --push failed: %v (stderr=%s)", err, errBuf.String())
	}
	if gotManual.Load() != 1 {
		t.Fatalf("expected 1 manual scan pushed, got %d", gotManual.Load())
	}

	// 2) 저장된 JSON 보고서 --push-report 전송 검증
	savedRep := &audit.AuditReport{
		Metadata: audit.ReportMetadata{
			ReportID:      "20261229-saved-001",
			SchemaVersion: audit.SchemaVersion,
			ToolVersion:   "v2.0.0",
			ScannedAt:     time.Now().UTC(),
			Hostname:      "airgap-host",
			Mode:          "offline",
			ScanType:      "daily_full",
		},
		Findings: []audit.Finding{},
	}
	if err := savedRep.SealIntegrity(); err != nil {
		t.Fatalf("SealIntegrity: %v", err)
	}
	repFile := filepath.Join(tmp, "saved.json")
	rawRep, _ := json.Marshal(savedRep)
	if err := os.WriteFile(repFile, rawRep, 0o600); err != nil {
		t.Fatalf("write saved.json: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if err := runWithDeps(context.Background(), []string{
		"--push-report", repFile,
		"--target-id", "tgt_air_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_airkey",
		"--outbox-dir", filepath.Join(tmp, "outbox2"),
		"--agent-config", filepath.Join(tmp, "agent2.json"),
		"--user-schedule",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--push-report failed: %v (stderr=%s)", err, errBuf.String())
	}
	if gotPushRep.Load() != 1 || !strings.Contains(out.String(), "PUSH REPORT OK") {
		t.Fatalf("expected --push-report success, got=%d out=%q", gotPushRep.Load(), out.String())
	}

	// 3) 사내 폐쇄망 --daily --offline 내부망 rec-api 자동 전송 검증 및 --no-push 생략 검증
	out.Reset()
	errBuf.Reset()
	if err := runWithDeps(context.Background(), []string{
		"--daily", "--offline",
		"--target-id", "tgt_off_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_offkey",
		"--outbox-dir", filepath.Join(tmp, "outbox3"),
		"--history-dir", filepath.Join(tmp, "hist3"),
		"--agent-config", filepath.Join(tmp, "agent3.json"),
		"--user-schedule",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--daily --offline failed: %v (stderr=%s)", err, errBuf.String())
	}
	if gotOfflineDaily.Load() != 1 {
		t.Fatalf("expected --daily --offline to push to internal rec-api, got %d", gotOfflineDaily.Load())
	}

	out.Reset()
	errBuf.Reset()
	if err := runWithDeps(context.Background(), []string{
		"--daily", "--offline", "--no-push",
		"--target-id", "tgt_off_01",
		"--push-url", srv.URL + "/api/v1/ingest/reports",
		"--push-key", "sa_live_offkey",
		"--outbox-dir", filepath.Join(tmp, "outbox4"),
		"--history-dir", filepath.Join(tmp, "hist4"),
		"--agent-config", filepath.Join(tmp, "agent4.json"),
		"--user-schedule",
	}, &out, &errBuf, deps); err != nil {
		t.Fatalf("--daily --offline --no-push failed: %v", err)
	}
	if gotOfflineDaily.Load() != 1 {
		t.Fatalf("expected --no-push to skip rec-api push, got %d", gotOfflineDaily.Load())
	}
}

func TestParseArgs_Phase3Profile(t *testing.T) {
	if _, err := ParseArgs([]string{"--profile", "unknown"}); !errors.Is(err, ErrInvalidOptionValue) {
		t.Fatalf("expected ErrInvalidOptionValue for invalid profile, got %v", err)
	}
	opts, err := ParseArgs([]string{"--profile", "patch,kisa,cis"})
	if err != nil {
		t.Fatalf("ParseArgs --profile failed: %v", err)
	}
	if len(opts.Profiles) != 3 || !opts.HasHeadlessQuery() {
		t.Fatalf("unexpected profiles: %+v", opts.Profiles)
	}
}

func TestWritePreservedAgentPaths(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "agent.json")
	keyPath := filepath.Join(tmp, "custom.key")
	outboxDir := filepath.Join(tmp, "outbox")

	// 1. 미생성 상태: 경로 뒤에 "(미생성)" 표시 확인
	var bufMissing bytes.Buffer
	writePreservedAgentPaths(&bufMissing, &CLIOptions{
		AgentConfigPath: cfgPath,
		OutboxDir:       outboxDir,
		UserSchedule:    true,
	})
	missingOut := bufMissing.String()
	if !strings.Contains(missingOut, cfgPath+" (미생성)") {
		t.Fatalf("expected missing config path marker, got:\n%s", missingOut)
	}
	if !strings.Contains(missingOut, outboxDir+" (미생성)") {
		t.Fatalf("expected missing outbox path marker, got:\n%s", missingOut)
	}

	// 2. 실제 파일/디렉토리 존재 및 agent.json 내 custom key_file/outbox_dir 반영 확인
	if err := os.MkdirAll(outboxDir, 0o700); err != nil {
		t.Fatalf("mkdir outbox failed: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("sa_live_dummy\n"), 0o600); err != nil {
		t.Fatalf("write key failed: %v", err)
	}
	rawCfg, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"key_file":       keyPath,
		"outbox_dir":     outboxDir,
	})
	if err != nil {
		t.Fatalf("marshal agent config failed: %v", err)
	}
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write agent config failed: %v", err)
	}

	var bufPresent bytes.Buffer
	writePreservedAgentPaths(&bufPresent, &CLIOptions{
		AgentConfigPath: cfgPath,
		UserSchedule:    true,
	})
	presentOut := bufPresent.String()
	for _, want := range []string{
		"- 보존됨 (설정)  : " + cfgPath + "\n",
		"- 보존됨 (키)    : " + keyPath + "\n",
		"- 보존됨 (Outbox): " + outboxDir + "\n",
	} {
		if !strings.Contains(presentOut, want) {
			t.Fatalf("expected %q in output, got:\n%s", want, presentOut)
		}
	}
}
