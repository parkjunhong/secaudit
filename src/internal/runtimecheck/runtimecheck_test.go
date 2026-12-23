// =======================================
// @author : parkjunhong77@gmail.com
// @title : 패치 후 미재시작 프로세스 및 커널 탐지 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package runtimecheck

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type fakeRunner struct {
	responses map[string]sysenv.CmdResult
}

func (f fakeRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	key := name + " " + strings.Join(args, " ")
	if res, ok := f.responses[key]; ok {
		return res
	}
	return sysenv.CmdResult{ExitCode: 1}
}

func (f fakeRunner) LookPath(file string) (string, error) {
	return "/usr/bin/" + file, nil
}

type fakeDirEntry struct {
	name  string
	isDir bool
}

func (d fakeDirEntry) Name() string { return d.name }
func (d fakeDirEntry) IsDir() bool  { return d.isDir }
func (d fakeDirEntry) Type() fs.FileMode {
	if d.isDir {
		return fs.ModeDir
	}
	return 0
}
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return nil, os.ErrNotExist }

type fakeProcFS struct {
	entries []fs.DirEntry
	files   map[string][]byte
	errs    map[string]error
}

func (f fakeProcFS) ReadDir(_ string) ([]fs.DirEntry, error) {
	return f.entries, nil
}

func (f fakeProcFS) ReadFile(name string) ([]byte, error) {
	norm := filepath.ToSlash(name)
	if err, ok := f.errs[norm]; ok {
		return nil, err
	}
	if data, ok := f.files[norm]; ok {
		return data, nil
	}
	return nil, os.ErrNotExist
}

func TestCheckDebianKernelRebootRequired(t *testing.T) {
	runner := fakeRunner{
		responses: map[string]sysenv.CmdResult{
			"uname -r": {ExitCode: 0, Stdout: "6.8.0-49-generic\n"},
			"dpkg-query -W -f=${Package}\t${db:Status-Status}\n": {
				ExitCode: 0,
				Stdout: strings.Join([]string{
					"openssl\tinstalled",
					"linux-image-6.8.0-49-generic\tinstalled",
					"linux-image-6.8.0-51-generic\tinstalled",
					"linux-image-6.8.0-52-generic\tconfig-files",
				}, "\n"),
			},
		},
	}

	proc := fakeProcFS{
		entries: []fs.DirEntry{
			fakeDirEntry{name: "100", isDir: true},
			fakeDirEntry{name: "200", isDir: true},
			fakeDirEntry{name: "300", isDir: true},
			fakeDirEntry{name: "cpuinfo", isDir: false},
		},
		files: map[string][]byte{
			"100/maps": []byte(strings.Join([]string{
				"7f1000-7f2000 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)",
				"7f3000-7f4000 r-xp 00000000 08:01 124 /usr/sbin/nginx (deleted)",
				"7f5000-7f6000 rw-s 00000000 00:01 125 /dev/shm/nginx.cache (deleted)",
				"7f7000-7f8000 r--p 00000000 08:01 126 /tmp/foo.so (deleted)",
			}, "\n")),
			"100/comm":   []byte("nginx\n"),
			"100/cgroup": []byte("0::/system.slice/nginx.service\n"),
			"200/maps":   []byte("7f1000-7f2000 r-xp 00000000 08:01 100 /usr/lib/x86_64-linux-gnu/libc.so.6\n"),
			"200/comm":   []byte("cron\n"),
		},
		errs: map[string]error{
			"300/maps": os.ErrPermission,
		},
	}

	res := Check(context.Background(), runner, sysenv.OSInfo{OSType: "linux", PkgMgr: "dpkg"}, proc)

	if !res.Kernel.Checked || !res.Kernel.RebootRequired {
		t.Fatalf("expected reboot required, got %+v", res.Kernel)
	}
	if res.Kernel.LatestInstalled != "6.8.0-51-generic" {
		t.Fatalf("unexpected latest kernel: %s", res.Kernel.LatestInstalled)
	}
	if len(res.Processes) != 1 {
		t.Fatalf("expected 1 stale process, got %d (%+v)", len(res.Processes), res.Processes)
	}
	p := res.Processes[0]
	if p.PID != 100 || p.Comm != "nginx" || p.Unit != "nginx.service" {
		t.Fatalf("unexpected stale process: %+v", p)
	}
	if len(p.DeletedFiles) != 2 {
		t.Fatalf("expected 2 relevant deleted files (filtering /dev/shm and /tmp), got %v", p.DeletedFiles)
	}
	if !strings.Contains(p.Remediation, "systemctl restart nginx.service") {
		t.Fatalf("unexpected remediation: %s", p.Remediation)
	}
	if res.PermissionSkipped != 1 {
		t.Fatalf("expected permission skipped 1, got %d", res.PermissionSkipped)
	}
	if !res.HasPendingAction() {
		t.Fatalf("expected HasPendingAction true")
	}
	hints := res.AffectedPackagesHint()
	if _, ok := hints["ssl"]; !ok {
		t.Fatalf("expected ssl hint in %v", hints)
	}
}

func TestCheckRPMKernelUpToDate(t *testing.T) {
	runner := fakeRunner{
		responses: map[string]sysenv.CmdResult{
			"uname -r": {ExitCode: 0, Stdout: "5.14.0-427.el9.x86_64\n"},
			"rpm -q --last kernel-core": {
				ExitCode: 0,
				Stdout: strings.Join([]string{
					"kernel-core-5.14.0-427.el9.x86_64 Mon 01 Dec 2026 09:00:00 AM KST",
					"kernel-core-5.14.0-362.el9.x86_64 Mon 01 Nov 2026 09:00:00 AM KST",
				}, "\n"),
			},
		},
	}

	proc := fakeProcFS{entries: nil, files: map[string][]byte{}}
	res := Check(context.Background(), runner, sysenv.OSInfo{OSType: "linux", PkgMgr: "rpm"}, proc)
	if !res.Kernel.Checked || res.Kernel.RebootRequired {
		t.Fatalf("expected kernel up-to-date, got %+v", res.Kernel)
	}
	if res.HasPendingAction() {
		t.Fatalf("expected HasPendingAction false")
	}
}

func TestCheckDarwinSkippedGracefully(t *testing.T) {
	res := Check(context.Background(), fakeRunner{}, sysenv.OSInfo{OSType: "darwin", PkgMgr: "brew", Kernel: "Darwin 24.0.0"}, nil)
	if res.Kernel.Checked || res.HasPendingAction() {
		t.Fatalf("expected darwin check skipped, got %+v", res)
	}
	if len(res.Notes) == 0 {
		t.Fatalf("expected explanatory note for darwin")
	}
}
