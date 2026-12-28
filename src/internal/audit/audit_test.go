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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/offlinedb"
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

type mockDirEntry struct {
	name  string
	isDir bool
}

func (d mockDirEntry) Name() string { return d.name }
func (d mockDirEntry) IsDir() bool  { return d.isDir }
func (d mockDirEntry) Type() fs.FileMode {
	if d.isDir {
		return fs.ModeDir
	}
	return 0
}
func (d mockDirEntry) Info() (fs.FileInfo, error) { return nil, os.ErrNotExist }

type mockProcFS struct {
	entries []fs.DirEntry
	files   map[string][]byte
}

func (m mockProcFS) ReadDir(_ string) ([]fs.DirEntry, error) { return m.entries, nil }
func (m mockProcFS) ReadFile(name string) ([]byte, error) {
	if b, ok := m.files[filepath.ToSlash(name)]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func TestEngine_OfflineDB_KEV_EPSS_And_RestartCheck(t *testing.T) {
	dbDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dbDir, "ubuntu"), 0o755); err != nil {
		t.Fatal(err)
	}
	hashes := make(map[string]string)
	writeDBFile := func(rel string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dbDir, filepath.FromSlash(rel)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		hashes[rel] = hex.EncodeToString(sum[:])
	}
	writeDBFile("kev.json", map[string]offlinedb.KEVEntry{
		"CVE-2024-5535": {CVEID: "CVE-2024-5535", DateAdded: "2024-07-01"},
	})
	writeDBFile("epss.json", map[string]offlinedb.EPSSEntry{
		"CVE-2024-5535": {EPSS: 0.90, Percentile: 0.99},
	})
	writeDBFile("ubuntu/noble.json", offlinedb.VendorDB{
		Distro:  "ubuntu",
		Release: "noble",
		Updated: time.Now().UTC(),
		Packages: map[string][]offlinedb.VendorFix{
			"openssl": {
				{
					Advisory:     "USN-6900-1",
					Package:      "openssl",
					FixedVersion: "3.0.13-0ubuntu3.4",
					Severity:     "high",
					CVEs:         []string{"CVE-2024-5535"},
					Title:        "OpenSSL buffer overread",
				},
			},
		},
	})
	mRaw, err := json.Marshal(offlinedb.Manifest{
		SchemaVersion: offlinedb.SchemaVersion,
		BuiltAt:       time.Now().UTC(),
		Sources:       []string{"cisa-kev", "first-epss"},
		SHA256Files:   hashes,
		RecordCounts:  map[string]int{"kev": 1, "epss": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "manifest.json"), mRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{
		paths: map[string]bool{"dpkg-query": true},
		cmds: map[string]sysenv.CmdResult{
			"uname -srm": {Stdout: "Linux 6.8.0-49-generic x86_64\n", ExitCode: 0},
			"uname -r":   {Stdout: "6.8.0-49-generic\n", ExitCode: 0},
			"dpkg-query -W -f=${Package}\t${db:Status-Status}\n": {
				Stdout:   "linux-image-6.8.0-49-generic\tinstalled\nlinux-image-6.8.0-51-generic\tinstalled\n",
				ExitCode: 0,
			},
			"dpkg-query": {
				Stdout:   "openssl\topenssl\t3.0.13-0ubuntu3.1\tamd64\tinstall ok installed\n",
				ExitCode: 0,
			},
		},
	}

	eng := NewEngine(runner, "v1.1.0-test")
	eng.DocRoot = t.TempDir()
	eng.DefaultDBDir = dbDir
	eng.ProcFS = mockProcFS{
		entries: []fs.DirEntry{mockDirEntry{name: "42", isDir: true}},
		files: map[string][]byte{
			"42/maps":   []byte("7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n"),
			"42/comm":   []byte("nginx\n"),
			"42/cgroup": []byte("0::/system.slice/nginx.service\n"),
		},
	}

	rep, err := eng.Run(context.Background(), Request{
		ScanAll:      true,
		Online:       false,
		CheckRestart: true,
		DBPath:       dbDir,
	}, nil)
	if err != nil {
		t.Fatalf("Engine.Run failed: %v", err)
	}
	if rep.Metadata.SchemaVersion != "2.1" {
		t.Fatalf("expected schema 2.1, got %s", rep.Metadata.SchemaVersion)
	}
	if rep.Metadata.Agent == nil || !strings.HasPrefix(rep.Metadata.Agent.MachineID, "sha256:") {
		t.Fatalf("expected AgentIdentity with sha256 machine_id, got %+v", rep.Metadata.Agent)
	}
	if ok, vErr := rep.VerifyIntegrity(); vErr != nil || !ok {
		t.Fatalf("expected valid SHA-256 integrity with AgentIdentity, ok=%t err=%v", ok, vErr)
	}
	if rep.RestartStatus == nil || !rep.RestartStatus.Kernel.RebootRequired || len(rep.RestartStatus.Processes) != 1 {
		t.Fatalf("expected reboot required and 1 stale process, got %+v", rep.RestartStatus)
	}
	if !rep.Summary.RebootRequired || rep.Summary.RestartCount != 1 {
		t.Fatalf("expected summary restart metrics, got %+v", rep.Summary)
	}
}

func TestV10ReportBackwardCompatibility(t *testing.T) {
	v10JSON := `{
  "metadata": {
    "report_id": "20261217-010203-deadbeef",
    "schema_version": "1.0",
    "tool_version": "v1.0.3",
    "scanned_at": "2026-12-17T01:02:03Z",
    "hostname": "legacy-host",
    "os_info": {"os_type": "linux", "pkg_mgr": "dpkg", "os_desc": "Ubuntu 24.04", "distro_id": "ubuntu"},
    "mode": "online",
    "scan_type": "full-scan",
    "duration_ms": 120
  },
  "summary": {"total": 1, "action_required": 1, "high": 1},
  "findings": [
    {
      "module": "patch",
      "advisory": "USN-6900-1",
      "title_short": "OpenSSL vuln",
      "title_full": "OpenSSL vuln",
      "status": "action_required",
      "status_text": "조치 필요",
      "severity": "high",
      "package": "openssl"
    }
  ],
  "integrity": {"algorithm": "sha256", "sha256": "dummy"}
}`
	var rep AuditReport
	if err := json.Unmarshal([]byte(v10JSON), &rep); err != nil {
		t.Fatalf("failed to unmarshal v1.0 report: %v", err)
	}
	if rep.Metadata.SchemaVersion != "1.0" || rep.Metadata.OfflineDB != nil || rep.RestartStatus != nil {
		t.Fatalf("unexpected fields when loading v1.0 report: %+v", rep.Metadata)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Risk != nil {
		t.Fatalf("unexpected findings in v1.0 report: %+v", rep.Findings)
	}
	if rep.Metadata.Agent != nil {
		t.Fatalf("expected nil Agent in v1.0 report, got %+v", rep.Metadata.Agent)
	}
}

func TestV20ReportBackwardCompatibility(t *testing.T) {
	v20JSON := `{
  "metadata": {
    "report_id": "20261225-010203-cafebabe",
    "schema_version": "2.0",
    "tool_version": "v1.3.0",
    "scanned_at": "2026-12-25T01:02:03Z",
    "hostname": "v20-host",
    "os_info": {"os_type": "rhel", "pkg_mgr": "rpm", "os_desc": "Rocky Linux 9", "distro_id": "rocky"},
    "mode": "online",
    "scan_type": "full-scan",
    "duration_ms": 200
  },
  "summary": {"total": 0},
  "findings": [],
  "integrity": {"algorithm": "sha256", "sha256": "dummy"}
}`
	var rep AuditReport
	if err := json.Unmarshal([]byte(v20JSON), &rep); err != nil {
		t.Fatalf("failed to unmarshal v2.0 report: %v", err)
	}
	if rep.Metadata.SchemaVersion != "2.0" || rep.Metadata.Agent != nil {
		t.Fatalf("unexpected v2.0 metadata: %+v", rep.Metadata)
	}
}
