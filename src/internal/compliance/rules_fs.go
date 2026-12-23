// =======================================
// @author : parkjunhong77@gmail.com
// @title : FS 도메인 OS 컴플라이언스 점검 규칙 (FS-001 ~ FS-009)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func fsRules() []ruleFunc {
	return []ruleFunc{
		checkFS001, checkFS002, checkFS003, checkFS004, checkFS005,
		checkFS006, checkFS007, checkFS008, checkFS009,
	}
}

func checkFS001(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-001", Domain: DomainFS, KISACode: "U-07", CISCode: "6.1.2", Title: "/etc/passwd 권한 <= 0644", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	return checkFilePermMax(cfs, meta, "/etc/passwd", 0o644)
}

func checkFS002(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-002", Domain: DomainFS, KISACode: "U-08", CISCode: "6.1.3", Title: "/etc/shadow 권한 <= 0640", Severity: advisory.SeverityCritical, Profiles: []string{"kisa", "cis"}}
	return checkFilePermMax(cfs, meta, "/etc/shadow", 0o640)
}

func checkFS003(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-003", Domain: DomainFS, KISACode: "U-09", CISCode: "6.1.4", Title: "/etc/hosts 권한 <= 0644", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	return checkFilePermMax(cfs, meta, "/etc/hosts", 0o644)
}

func checkFS004(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-004", Domain: DomainFS, KISACode: "U-12", CISCode: "6.1.10", Title: "/etc/services 권한 <= 0644", Severity: advisory.SeverityLow, Profiles: []string{"kisa", "cis"}}
	return checkFilePermMax(cfs, meta, "/etc/services", 0o644)
}

func checkFS005(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-005", Domain: DomainFS, KISACode: "U-05", CISCode: "6.2.6", Title: "PATH 내 현재 디렉토리(.) 또는 빈 항목(::) 미포함", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	pathVal := cfs.Getenv("PATH")
	for _, seg := range strings.Split(pathVal, ":") {
		if seg == "." || (pathVal != "" && seg == "") {
			return failResult(meta, fmt.Sprintf("PATH에 안전하지 않은 항목 포함: %q", pathVal), "/etc/profile 및 ~/.bashrc에서 PATH의 '.' 또는 '::' 항목을 제거하세요.")
		}
	}
	return passResult(meta, "PATH 안전성 양호")
}

func checkFS006(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-006", Domain: DomainFS, KISACode: "U-13", CISCode: "6.1.13", Title: "허용목록 외 비정상 SUID/SGID 바이너리 점검", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	allow := map[string]bool{
		"sudo": true, "su": true, "passwd": true, "chsh": true, "chfn": true,
		"gpasswd": true, "newgrp": true, "mount": true, "umount": true,
		"fusermount": true, "fusermount3": true, "pkexec": true, "ssh-keysign": true,
		"unix_chkpwd": true, "ping": true, "crontab": true,
	}
	var unusual []string
	skipped := false
	for _, dir := range []string{"/usr/bin", "/usr/sbin"} {
		entries, err := cfs.ReadDir(dir)
		if err != nil {
			if isPermErr(err) {
				skipped = true
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			info, sErr := e.Info()
			if sErr != nil {
				continue
			}
			if info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 && !allow[e.Name()] {
				unusual = append(unusual, filepath.Join(dir, e.Name()))
			}
		}
	}
	if len(unusual) > 0 {
		return failResult(meta, "허용목록 외 SUID/SGID 발견: "+strings.Join(unusual, ", "), "불필요한 SUID/SGID 비트를 제거하세요 (sudo chmod u-s,g-s <파일>).")
	}
	if skipped {
		return permResult(meta, "/usr/bin 또는 /usr/sbin")
	}
	return passResult(meta, "비정상 SUID/SGID 바이너리가 발견되지 않았습니다.")
}

func checkFS007(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-007", Domain: DomainFS, KISACode: "U-15", CISCode: "6.1.10", Title: "Sticky Bit 없는 World-Writable 디렉토리 점검", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	var bad []string
	for _, dir := range []string{"/tmp", "/var/tmp"} {
		info, err := cfs.Stat(dir)
		if err != nil {
			if isPermErr(err) {
				return permResult(meta, dir)
			}
			continue
		}
		mode := info.Mode()
		if mode.Perm()&0o002 != 0 && mode&fs.ModeSticky == 0 {
			bad = append(bad, dir)
		}
	}
	if len(bad) > 0 {
		return failResult(meta, "Sticky bit 누락 World-Writable 디렉토리: "+strings.Join(bad, ", "), "sudo chmod +t "+strings.Join(bad, " "))
	}
	return passResult(meta, "/tmp, /var/tmp Sticky Bit 설정 양호")
}

func checkFS008(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-008", Domain: DomainFS, KISACode: "U-14", CISCode: "5.4.4", Title: "기본 umask 설정 (022 또는 027)", Severity: advisory.SeverityLow, Profiles: []string{"kisa", "cis"}}
	for _, p := range []string{"/etc/profile", "/etc/login.defs"} {
		raw, err := cfs.ReadFile(p)
		if err != nil {
			continue
		}
		txt := strings.ToLower(string(raw))
		if strings.Contains(txt, "umask 022") || strings.Contains(txt, "umask 027") ||
			strings.Contains(txt, "umask\t022") || strings.Contains(txt, "umask\t027") ||
			strings.Contains(txt, "umask           022") || strings.Contains(txt, "umask 0022") || strings.Contains(txt, "umask 0027") {
			return passResult(meta, fmt.Sprintf("%s 기본 umask 설정 양호", p))
		}
	}
	return failResult(meta, "기본 umask(022/027) 설정이 확인되지 않았습니다.", "/etc/profile 및 /etc/login.defs에 'umask 027'을 설정하세요.")
}

func checkFS009(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "FS-009", Domain: DomainFS, CISCode: "1.1.2", Title: "/tmp, /dev/shm의 nodev,nosuid,noexec 마운트 옵션", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	raw, err := cfs.ReadFile("/proc/mounts")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/proc/mounts")
		}
		return passResult(meta, "/proc/mounts 없음 (해당 없음)")
	}
	var missing []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if f[1] == "/tmp" || f[1] == "/dev/shm" {
			opts := f[3]
			if !strings.Contains(opts, "nodev") || !strings.Contains(opts, "nosuid") || !strings.Contains(opts, "noexec") {
				missing = append(missing, fmt.Sprintf("%s(%s)", f[1], opts))
			}
		}
	}
	if len(missing) > 0 {
		return failResult(meta, "보안 마운트 옵션 누락: "+strings.Join(missing, ", "), "/etc/fstab에서 nodev,nosuid,noexec 옵션을 추가하세요.")
	}
	return passResult(meta, "/tmp, /dev/shm 보안 마운트 옵션 양호")
}
