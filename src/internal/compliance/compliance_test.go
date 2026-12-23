// =======================================
// @author : parkjunhong77@gmail.com
// @title : KISA/CIS 42개 OS 컴플라이언스 규칙 Golden Fixture 단위 테스트
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type mockFileInfo struct {
	name  string
	mode  fs.FileMode
	isDir bool
}

func (m mockFileInfo) Name() string       { return m.name }
func (m mockFileInfo) Size() int64        { return 100 }
func (m mockFileInfo) Mode() fs.FileMode  { return m.mode }
func (m mockFileInfo) ModTime() time.Time { return time.Time{} }
func (m mockFileInfo) IsDir() bool        { return m.isDir }
func (m mockFileInfo) Sys() any           { return nil }

type mockDirEntry struct {
	info mockFileInfo
}

func (d mockDirEntry) Name() string               { return d.info.name }
func (d mockDirEntry) IsDir() bool                { return d.info.isDir }
func (d mockDirEntry) Type() fs.FileMode          { return d.info.mode.Type() }
func (d mockDirEntry) Info() (fs.FileInfo, error) { return d.info, nil }

type mockFS struct {
	files map[string]string
	stats map[string]mockFileInfo
	dirs  map[string][]fs.DirEntry
	errs  map[string]error
	env   map[string]string
}

func (m *mockFS) ReadFile(path string) ([]byte, error) {
	if err, ok := m.errs[path]; ok {
		return nil, err
	}
	if v, ok := m.files[path]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (m *mockFS) Stat(path string) (fs.FileInfo, error) {
	if err, ok := m.errs[path]; ok {
		return nil, err
	}
	if info, ok := m.stats[path]; ok {
		return info, nil
	}
	return nil, os.ErrNotExist
}

func (m *mockFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if err, ok := m.errs[path]; ok {
		return nil, err
	}
	if d, ok := m.dirs[path]; ok {
		return d, nil
	}
	return nil, os.ErrNotExist
}

func (m *mockFS) Getenv(key string) string {
	return m.env[key]
}

type mockRunner struct {
	active map[string]bool
}

func (r mockRunner) Run(_ context.Context, _ time.Duration, _ map[string]string, name string, args ...string) sysenv.CmdResult {
	if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
		if r.active[args[1]] {
			return sysenv.CmdResult{ExitCode: 0, Stdout: "active\n"}
		}
		return sysenv.CmdResult{ExitCode: 3, Stdout: "inactive\n"}
	}
	return sysenv.CmdResult{ExitCode: 1}
}

func (r mockRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

func hardenedFS() *mockFS {
	return &mockFS{
		files: map[string]string{
			"/etc/passwd":                                  "root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/home/app:/bin/bash\n",
			"/etc/shadow":                                  "root:$6$hash:19000:0:99999:7:::\napp:$6$hash:19000:0:99999:7:::\n",
			"/etc/security/pwquality.conf":                 "minlen = 12\ndcredit = -1\n",
			"/etc/security/faillock.conf":                  "deny = 5\nunlock_time = 900\n",
			"/etc/login.defs":                              "PASS_MAX_DAYS 90\nUMASK 027\n",
			"/etc/pam.d/su":                                "auth required pam_wheel.so\n",
			"/etc/profile":                                 "umask 027\nexport TMOUT=600\n",
			"/etc/sudoers":                                 "root ALL=(ALL:ALL) ALL\n",
			"/etc/ssh/sshd_config":                         "PermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication no\nMaxAuthTries 3\nCiphers aes256-gcm@openssh.com\nX11Forwarding no\nClientAliveInterval 300\nClientAliveCountMax 3\n",
			"/proc/mounts":                                 "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n",
			"/proc/net/tcp":                                "sl local_address rem_address st\n0: 00000000:0016 00000000:0000 0A\n",
			"/proc/sys/net/ipv4/ip_forward":                "0\n",
			"/proc/sys/net/ipv4/tcp_syncookies":            "1\n",
			"/proc/sys/net/ipv4/conf/all/rp_filter":        "1\n",
			"/proc/sys/net/ipv4/conf/all/accept_redirects": "0\n",
			"/proc/sys/kernel/randomize_va_space":          "2\n",
			"/proc/sys/kernel/kptr_restrict":               "1\n",
			"/proc/sys/kernel/dmesg_restrict":              "1\n",
			"/etc/audit/rules.d/secaudit.rules":            "-w /etc/passwd -p wa\n-w /etc/shadow -p wa\n-w /etc/sudoers -p wa\n",
		},
		stats: map[string]mockFileInfo{
			"/etc/ssh/sshd_config": {name: "sshd_config", mode: 0o600},
			"/etc/passwd":          {name: "passwd", mode: 0o644},
			"/etc/shadow":          {name: "shadow", mode: 0o640},
			"/etc/hosts":           {name: "hosts", mode: 0o644},
			"/etc/services":        {name: "services", mode: 0o644},
			"/etc/crontab":         {name: "crontab", mode: 0o600},
			"/tmp":                 {name: "tmp", mode: fs.ModeDir | fs.ModeSticky | 0o777, isDir: true},
			"/var/tmp":             {name: "tmp", mode: fs.ModeDir | fs.ModeSticky | 0o777, isDir: true},
			"/var/log/auth.log":    {name: "auth.log", mode: 0o640},
			"/var/log/journal":     {name: "journal", mode: fs.ModeDir | 0o755, isDir: true},
		},
		dirs: map[string][]fs.DirEntry{
			"/etc/audit/rules.d": {mockDirEntry{info: mockFileInfo{name: "secaudit.rules", mode: 0o640}}},
			"/usr/bin":           {mockDirEntry{info: mockFileInfo{name: "sudo", mode: fs.ModeSetuid | 0o755}}},
		},
		errs: map[string]error{},
		env:  map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin"},
	}
}

func TestAll42RulesHardenedPass(t *testing.T) {
	runner := mockRunner{active: map[string]bool{"ufw": true, "chronyd": true, "auditd": true, "rsyslog": true}}
	results, sum := Run(context.Background(), []string{"all"}, hardenedFS(), runner)

	if len(results) != 42 {
		t.Fatalf("expected 42 total compliance rules, got %d", len(results))
	}
	if sum.Failed != 0 || sum.PermissionSkipped != 0 || sum.OverallScore != 100 || sum.Grade != "A+" {
		var failed []string
		for _, r := range results {
			if r.Status != advisory.StatusResolved {
				failed = append(failed, r.Meta.RuleID+": "+r.Detail)
			}
		}
		t.Fatalf("expected 100/A+, got score=%.1f grade=%s failed=%v", sum.OverallScore, sum.Grade, failed)
	}
}

func TestNonRootPermissionRequiredExcludedFromScore(t *testing.T) {
	cfs := hardenedFS()
	cfs.errs["/etc/shadow"] = os.ErrPermission
	cfs.errs["/etc/sudoers"] = os.ErrPermission
	cfs.errs["/etc/audit/rules.d"] = os.ErrPermission

	runner := mockRunner{active: map[string]bool{"ufw": true, "chronyd": true, "auditd": true, "rsyslog": true}}
	results, sum := Run(context.Background(), []string{"all"}, cfs, runner)

	if len(results) != 42 {
		t.Fatalf("expected 42 results, got %d", len(results))
	}
	if sum.PermissionSkipped != 4 { // ACCT-004, ACCT-009, FS-002, LOG-002
		t.Fatalf("expected 4 permission_required (ACCT-004, ACCT-009, FS-002, LOG-002), got %d", sum.PermissionSkipped)
	}
	if sum.OverallScore != 100 || !strings.Contains(sum.Notice, "미점검(권한 필요): 4건") {
		t.Fatalf("expected permission_required excluded from denominator and notice set, got %+v", sum)
	}
}

func TestVulnerableHostDetectedAndProfileFiltered(t *testing.T) {
	cfs := &mockFS{
		files: map[string]string{
			"/etc/passwd":                   "root:x:0:0::/root:/bin/bash\nhacker:x:0:0::/tmp:/bin/sh\n",
			"/etc/shadow":                   "root::19000:0:99999:7:::\n",
			"/etc/ssh/sshd_config":          "PermitRootLogin yes\nPermitEmptyPasswords yes\nCiphers aes128-cbc\nX11Forwarding yes\n",
			"/proc/net/tcp":                 "sl local_address rem_address st\n0: 00000000:0017 00000000:0000 0A\n",
			"/proc/sys/net/ipv4/ip_forward": "1\n",
		},
		stats: map[string]mockFileInfo{
			"/etc/shadow": {name: "shadow", mode: 0o666},
			"/tmp":        {name: "tmp", mode: fs.ModeDir | 0o777, isDir: true},
		},
		env: map[string]string{"PATH": ".:/usr/bin"},
	}
	runner := mockRunner{active: map[string]bool{"telnet": true}}

	kisaResults, kisaSum := Run(context.Background(), []string{"kisa"}, cfs, runner)
	if len(kisaResults) == 0 || kisaResults == nil || kisaSum.Failed == 0 {
		t.Fatalf("expected KISA failures detected, got %d results / %+v", len(kisaResults), kisaSum)
	}
	if kisaSum.Grade == "A+" {
		t.Fatalf("expected low grade on vulnerable host, got %+v", kisaSum)
	}
	for _, r := range kisaResults {
		if !matchesAnyProfile(r.Meta.Profiles, []string{"kisa"}) {
			t.Fatalf("rule %s should not run under kisa profile", r.Meta.RuleID)
		}
	}
}
