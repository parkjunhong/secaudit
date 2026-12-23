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
	"context"
	"errors"
	"strings"
	"testing"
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
