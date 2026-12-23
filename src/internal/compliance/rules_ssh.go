// =======================================
// @author : parkjunhong77@gmail.com
// @title : SSH 도메인 OS 컴플라이언스 점검 규칙 (SSH-001 ~ SSH-008)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func sshRules() []ruleFunc {
	return []ruleFunc{
		checkSSH001, checkSSH002, checkSSH003, checkSSH004,
		checkSSH005, checkSSH006, checkSSH007, checkSSH008,
	}
}

func loadSSHDConfig(cfs ComplianceFS) (map[string]string, bool, error) {
	cfg := make(map[string]string)
	paths := []string{"/etc/ssh/sshd_config"}
	if entries, err := cfs.ReadDir("/etc/ssh/sshd_config.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				paths = append(paths, filepath.Join("/etc/ssh/sshd_config.d", e.Name()))
			}
		}
	}
	readAny := false
	for _, p := range paths {
		raw, err := cfs.ReadFile(p)
		if err != nil {
			if isPermErr(err) && p == "/etc/ssh/sshd_config" {
				return cfg, false, err
			}
			continue
		}
		readAny = true
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			fields := strings.Fields(t)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			// OpenSSH first-match-wins 원칙 반영
			if _, exists := cfg[key]; !exists {
				cfg[key] = strings.Join(fields[1:], " ")
			}
		}
	}
	return cfg, readAny, nil
}

func checkSSH001(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-001", Domain: DomainSSH, KISACode: "U-01", CISCode: "5.2.10", Title: "Root 원격 로그인 차단", Severity: advisory.SeverityCritical, Profiles: []string{"kisa", "cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	v := strings.ToLower(cfg["permitrootlogin"])
	if v == "no" || v == "prohibit-password" || v == "without-password" {
		return passResult(meta, "PermitRootLogin "+v+" 양호")
	}
	return failResult(meta, fmt.Sprintf("PermitRootLogin=%s (권장: no)", v), "/etc/ssh/sshd_config.d/99-hardening.conf에 'PermitRootLogin no'를 설정하고 sudo sshd -t && sudo systemctl reload sshd를 실행하세요.")
}

func checkSSH002(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-002", Domain: DomainSSH, CISCode: "5.2.11", Title: "빈 패스워드 로그인 차단", Severity: advisory.SeverityCritical, Profiles: []string{"cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	v := strings.ToLower(cfg["permitemptypasswords"])
	if v == "yes" {
		return failResult(meta, "PermitEmptyPasswords yes 설정 위험", "'PermitEmptyPasswords no'로 변경하세요.")
	}
	return passResult(meta, "PermitEmptyPasswords no(또는 기본값) 양호")
}

func checkSSH003(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-003", Domain: DomainSSH, CISCode: "5.2.12", Title: "키 기반 인증 강제 (PasswordAuthentication no)", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	if strings.ToLower(cfg["passwordauthentication"]) == "no" {
		return passResult(meta, "PasswordAuthentication no 양호")
	}
	return failResult(meta, "PasswordAuthentication이 비활성화되지 않았습니다.", "SSH 공개키 등록 확인 후 'PasswordAuthentication no'를 설정하세요.")
}

func checkSSH004(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-004", Domain: DomainSSH, CISCode: "5.2.7", Title: "최대 인증 시도 횟수 제한 (MaxAuthTries <= 4)", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	if n, cErr := strconv.Atoi(cfg["maxauthtries"]); cErr == nil && n > 0 && n <= 4 {
		return passResult(meta, fmt.Sprintf("MaxAuthTries=%d 양호", n))
	}
	return failResult(meta, fmt.Sprintf("MaxAuthTries=%q (권장: <= 4)", cfg["maxauthtries"]), "'MaxAuthTries 4'를 설정하세요.")
}

func checkSSH005(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-005", Domain: DomainSSH, CISCode: "5.2.13", Title: "취약 암호/MAC/KEX 알고리즘 배제", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	combined := strings.ToLower(cfg["ciphers"] + " " + cfg["macs"] + " " + cfg["kexalgorithms"])
	var weak []string
	for _, tok := range []string{"-cbc", "arcfour", "hmac-md5", "hmac-sha1", "diffie-hellman-group1-sha1"} {
		if strings.Contains(combined, tok) {
			weak = append(weak, tok)
		}
	}
	if len(weak) > 0 {
		return failResult(meta, "취약 SSH 알고리즘 감지: "+strings.Join(weak, ", "), "CBC/RC4/MD5/SHA1/DH-group1 알고리즘을 제거하세요.")
	}
	return passResult(meta, "취약 SSH 암호/MAC/KEX 알고리즘이 없습니다.")
}

func checkSSH006(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-006", Domain: DomainSSH, CISCode: "5.2.6", Title: "X11 포워딩 비활성화", Severity: advisory.SeverityLow, Profiles: []string{"cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	if strings.ToLower(cfg["x11forwarding"]) == "yes" {
		return failResult(meta, "X11Forwarding yes 설정 감지", "'X11Forwarding no'로 변경하세요.")
	}
	return passResult(meta, "X11Forwarding no(또는 기본값) 양호")
}

func checkSSH007(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-007", Domain: DomainSSH, KISACode: "U-54", CISCode: "5.2.16", Title: "SSH 유휴 세션 타임아웃 설정", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	cfg, ok, err := loadSSHDConfig(cfs)
	if err != nil {
		return permResult(meta, "/etc/ssh/sshd_config")
	}
	if !ok {
		return passResult(meta, "sshd_config가 없어 해당 없음")
	}
	interval, err1 := strconv.Atoi(cfg["clientaliveinterval"])
	countMax, err2 := strconv.Atoi(cfg["clientalivecountmax"])
	if err1 == nil && interval > 0 && interval <= 300 && (err2 != nil || countMax <= 3) {
		return passResult(meta, fmt.Sprintf("ClientAliveInterval=%d, CountMax=%s 양호", interval, cfg["clientalivecountmax"]))
	}
	return failResult(meta, "ClientAliveInterval(<=300) / ClientAliveCountMax(<=3) 미설정", "'ClientAliveInterval 300' 및 'ClientAliveCountMax 3'을 설정하세요.")
}

func checkSSH008(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SSH-008", Domain: DomainSSH, CISCode: "5.2.1", Title: "/etc/ssh/sshd_config 권한 <= 0600", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	return checkFilePermMax(cfs, meta, "/etc/ssh/sshd_config", 0o600)
}
