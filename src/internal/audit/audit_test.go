// =======================================
// @author : parkjunhong77@gmail.com
// @title : 감사 엔진, 로컬 체인지로그 2차 교차 검증, SHA-256 무결성 및 Diff 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-17
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type fakeRunner struct {
	cmds  map[string]sysenv.CmdResult
	paths map[string]bool
}

func (f *fakeRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	key := name + " " + strings.Join(args, " ")
	if r, ok := f.cmds[key]; ok {
		return r
	}
	if r, ok := f.cmds[name]; ok {
		return r
	}
	return sysenv.CmdResult{ExitCode: 1, Err: errors.New("unmocked: " + key)}
}

func (f *fakeRunner) LookPath(file string) (string, error) {
	if f.paths[file] {
		return "/usr/bin/" + file, nil
	}
	return "", errors.New("not found")
}

func TestEngine_OfflineCrossVerifyChangelog_And_Integrity(t *testing.T) {
	docRoot := t.TempDir()
	pkgDir := filepath.Join(docRoot, "openssl")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	clText := `openssl (3.0.13-0ubuntu3.2) noble-security; urgency=medium

  * SECURITY UPDATE: Fix buffer overread
    - CVE-2024-5535

 -- Ubuntu Security Team <security@ubuntu.com>  Mon, 15 Jul 2024 10:00:00 +0000
`
	if err := os.WriteFile(filepath.Join(pkgDir, "changelog.Debian"), []byte(clText), 0o644); err != nil {
		t.Fatalf("write changelog: %v", err)
	}

	runner := &fakeRunner{
		paths: map[string]bool{"dpkg-query": true},
		cmds: map[string]sysenv.CmdResult{
			"uname -srm": {Stdout: "Linux 6.8.0-51-generic x86_64\n", ExitCode: 0},
			"dpkg-query": {
				Stdout:   "openssl\topenssl\t3.0.13-0ubuntu3.2\tamd64\tinstall ok installed\n",
				ExitCode: 0,
			},
		},
	}

	eng := NewEngine(runner, "v1.0.0-test")
	eng.DocRoot = docRoot

	rep, err := eng.Run(context.Background(), Request{
		TargetPackages: []string{"openssl"},
		OSSNumbers:     []string{"CVE-2024-5535"},
		Online:         false,
	}, nil)
	if err != nil {
		t.Fatalf("Engine.Run failed: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings len = %d, want 1", len(rep.Findings))
	}
	if rep.Findings[0].Status != advisory.StatusResolved {
		t.Fatalf("expected offline cross-verify to resolve CVE via changelog, got %s (%s)", rep.Findings[0].Status, rep.Findings[0].StatusText)
	}
	if len(rep.Findings[0].ChangelogBlocks) == 0 {
		t.Error("expected matched changelog blocks on finding")
	}

	ok, err := rep.VerifyIntegrity()
	if err != nil || !ok {
		t.Fatalf("VerifyIntegrity = (%v, %v), want (true, nil)", ok, err)
	}

	// 위변조 탐지 테스트
	rep.Findings[0].StatusText = "변조됨"
	ok, err = rep.VerifyIntegrity()
	if err != nil || ok {
		t.Fatalf("expected tampered report to fail integrity check, got (%v, %v)", ok, err)
	}
}

func TestCompareReports(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

	oldRep := &AuditReport{
		Metadata: ReportMetadata{ReportID: "r1", ScannedAt: t0, Hostname: "srv1"},
		Findings: []Finding{
			{Advisory: "CVE-2024-1000", Package: "openssl", Severity: advisory.SeverityCritical, Status: advisory.StatusActionRequired, TitleShort: "old fixed"},
			{Advisory: "CVE-2024-2000", Package: "glibc", Severity: advisory.SeverityHigh, Status: advisory.StatusActionRequired, TitleShort: "persisted"},
		},
	}
	newRep := &AuditReport{
		Metadata: ReportMetadata{ReportID: "r2", ScannedAt: t1, Hostname: "srv1"},
		Findings: []Finding{
			{Advisory: "CVE-2024-1000", Package: "openssl", Severity: advisory.SeverityCritical, Status: advisory.StatusResolved, TitleShort: "old fixed"},
			{Advisory: "CVE-2024-2000", Package: "glibc", Severity: advisory.SeverityHigh, Status: advisory.StatusActionRequired, TitleShort: "persisted"},
			{Advisory: "CVE-2026-9999", Package: "nginx", Severity: advisory.SeverityHigh, Status: advisory.StatusActionRequired, TitleShort: "new vuln"},
		},
	}

	diff := CompareReports(oldRep, newRep)
	if diff.AddedCount != 1 || diff.ResolvedCnt != 1 || diff.PersistedCnt != 1 {
		t.Fatalf("unexpected diff counts: %+v", diff)
	}
	for _, it := range diff.Items {
		if it.Kind == DiffPersisted && it.DaysPersisted != 16 {
			t.Errorf("DaysPersisted = %d, want 16", it.DaysPersisted)
		}
	}
}
