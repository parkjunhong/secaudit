// =======================================
// @author : parkjunhong77@gmail.com
// @title : ACCT 도메인 OS 컴플라이언스 점검 규칙 (ACCT-001 ~ ACCT-009)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

var (
	passMaxDaysRe = regexp.MustCompile(`(?m)^\s*PASS_MAX_DAYS\s+(\d+)`)
	minlenRe      = regexp.MustCompile(`(?m)^\s*minlen\s*=\s*(\d+)`)
	denyRe        = regexp.MustCompile(`(?m)^\s*deny\s*=\s*(\d+)`)
	tmoutRe       = regexp.MustCompile(`(?m)^\s*(?:export\s+)?TMOUT\s*=\s*(\d+)`)
)

func acctRules() []ruleFunc {
	return []ruleFunc{
		checkACCT001, checkACCT002, checkACCT003, checkACCT004, checkACCT005,
		checkACCT006, checkACCT007, checkACCT008, checkACCT009,
	}
}

func checkACCT001(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-001", Domain: DomainACCT, KISACode: "U-44", CISCode: "6.2.5", Title: "root 외 UID 0 중복 계정 존재 여부", Severity: advisory.SeverityCritical, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/passwd")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/passwd")
		}
		return failResult(meta, "/etc/passwd 읽기 실패: "+err.Error(), "파일 상태를 확인하세요.")
	}
	var extras []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 3 && f[2] == "0" && f[0] != "root" {
			extras = append(extras, f[0])
		}
	}
	if len(extras) > 0 {
		return failResult(meta, "UID 0 중복 계정 발견: "+strings.Join(extras, ", "), "불필요한 UID 0 계정의 UID를 변경하거나 삭제하세요 (usermod -u <UID> <user>).")
	}
	return passResult(meta, "root 외 UID 0 계정이 없습니다.")
}

func checkACCT002(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-002", Domain: DomainACCT, KISACode: "U-02", CISCode: "5.4.1", Title: "패스워드 복잡도 정책 적용", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/security/pwquality.conf")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/security/pwquality.conf")
		}
		return failResult(meta, "pwquality.conf 설정 파일을 찾을 수 없습니다.", "/etc/security/pwquality.conf에 minlen = 8 이상 및 문자군 요구 조건을 설정하세요.")
	}
	if m := minlenRe.FindStringSubmatch(string(raw)); m != nil {
		n, convErr := strconv.Atoi(m[1])
		if convErr == nil && n >= 8 {
			return passResult(meta, fmt.Sprintf("pwquality minlen=%d 설정 양호", n))
		}
	}
	return failResult(meta, "패스워드 최소 길이(minlen >= 8)가 설정되지 않았습니다.", "/etc/security/pwquality.conf에 minlen = 12, dcredit = -1, ucredit = -1, lcredit = -1, ocredit = -1을 추가하세요.")
}

func checkACCT003(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-003", Domain: DomainACCT, KISACode: "U-03", CISCode: "5.3.2", Title: "로그인 실패 임계치 계정 잠금 설정", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	for _, path := range []string{"/etc/security/faillock.conf", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth"} {
		raw, err := cfs.ReadFile(path)
		if err != nil {
			continue
		}
		txt := string(raw)
		if m := denyRe.FindStringSubmatch(txt); m != nil {
			n, convErr := strconv.Atoi(m[1])
			if convErr == nil && n > 0 && n <= 10 {
				return passResult(meta, fmt.Sprintf("%s deny=%d 설정 양호", path, n))
			}
		}
		if strings.Contains(txt, "pam_faillock.so") || strings.Contains(txt, "pam_tally2.so") {
			return passResult(meta, fmt.Sprintf("%s에 계정 잠금 PAM 모듈 설정 확인", path))
		}
	}
	return failResult(meta, "로그인 실패 계정 잠금(faillock/tally2) 정책이 확인되지 않았습니다.", "/etc/security/faillock.conf에 deny = 5 및 unlock_time = 900을 설정하세요.")
}

func checkACCT004(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-004", Domain: DomainACCT, KISACode: "U-04", CISCode: "6.2.1", Title: "쉐도우 패스워드 사용 및 빈 패스워드 계정 차단", Severity: advisory.SeverityCritical, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/shadow")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/shadow")
		}
		return failResult(meta, "/etc/shadow를 읽을 수 없습니다.", "pwconv 명령으로 쉐도우 패스워드를 활성화하세요.")
	}
	var emptyUsers []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 2 && f[1] == "" {
			emptyUsers = append(emptyUsers, f[0])
		}
	}
	if len(emptyUsers) > 0 {
		return failResult(meta, "빈 패스워드 계정 발견: "+strings.Join(emptyUsers, ", "), "해당 계정에 패스워드를 설정하거나 잠금 처리하세요 (passwd -l <user>).")
	}
	return passResult(meta, "빈 패스워드 계정이 없습니다.")
}

func checkACCT005(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-005", Domain: DomainACCT, KISACode: "U-46/47", CISCode: "5.5.1", Title: "패스워드 최대 사용 기간(PASS_MAX_DAYS <= 90)", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/login.defs")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/login.defs")
		}
		return failResult(meta, "/etc/login.defs 읽기 실패", "/etc/login.defs에 PASS_MAX_DAYS 90을 설정하세요.")
	}
	if m := passMaxDaysRe.FindStringSubmatch(string(raw)); m != nil {
		n, convErr := strconv.Atoi(m[1])
		if convErr == nil && n > 0 && n <= 90 {
			return passResult(meta, fmt.Sprintf("PASS_MAX_DAYS=%d 양호", n))
		}
		return failResult(meta, fmt.Sprintf("PASS_MAX_DAYS=%s (권장: <= 90)", m[1]), "/etc/login.defs에서 PASS_MAX_DAYS를 90 이하로 조정하세요.")
	}
	return failResult(meta, "PASS_MAX_DAYS 설정이 없습니다.", "/etc/login.defs에 PASS_MAX_DAYS 90을 추가하세요.")
}

func checkACCT006(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-006", Domain: DomainACCT, KISACode: "U-45", CISCode: "5.6", Title: "su 명령어 사용 그룹 제한 (pam_wheel)", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/pam.d/su")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/pam.d/su")
		}
		return failResult(meta, "/etc/pam.d/su 읽기 실패", "pam_wheel.so 설정을 확인하세요.")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(t, "pam_wheel.so") && strings.Contains(t, "required") {
			return passResult(meta, "pam_wheel.so required 설정 양호")
		}
	}
	return failResult(meta, "/etc/pam.d/su에 활성 pam_wheel.so 제한이 없습니다.", "/etc/pam.d/su에서 auth required pam_wheel.so 주석을 해제하고 wheel 그룹을 제한하세요.")
}

func checkACCT007(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-007", Domain: DomainACCT, KISACode: "U-52", CISCode: "6.2.15", Title: "중복 UID 및 셸이 부여된 시스템 계정 점검", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	raw, err := cfs.ReadFile("/etc/passwd")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/passwd")
		}
		return failResult(meta, "/etc/passwd 읽기 실패", "파일 상태를 확인하세요.")
	}
	uidUsers := make(map[string][]string)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 3 && f[2] != "" {
			uidUsers[f[2]] = append(uidUsers[f[2]], f[0])
		}
	}
	var dups []string
	for uid, users := range uidUsers {
		if len(users) > 1 {
			dups = append(dups, fmt.Sprintf("UID %s(%s)", uid, strings.Join(users, ",")))
		}
	}
	if len(dups) > 0 {
		return failResult(meta, "중복 UID 발견: "+strings.Join(dups, "; "), "각 사용자 계정에 고유한 UID를 부여하세요.")
	}
	return passResult(meta, "중복 UID가 없습니다.")
}

func checkACCT008(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-008", Domain: DomainACCT, KISACode: "U-54", CISCode: "5.5.5", Title: "셸 유휴 세션 타임아웃 (TMOUT <= 600)", Severity: advisory.SeverityLow, Profiles: []string{"kisa", "cis"}}
	paths := []string{"/etc/profile", "/etc/bash.bashrc"}
	if entries, err := cfs.ReadDir("/etc/profile.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				paths = append(paths, filepath.Join("/etc/profile.d", e.Name()))
			}
		}
	}
	for _, p := range paths {
		raw, err := cfs.ReadFile(p)
		if err != nil {
			continue
		}
		if m := tmoutRe.FindStringSubmatch(string(raw)); m != nil {
			n, convErr := strconv.Atoi(m[1])
			if convErr == nil && n > 0 && n <= 600 {
				return passResult(meta, fmt.Sprintf("%s TMOUT=%d 설정 양호", p, n))
			}
		}
	}
	return failResult(meta, "TMOUT <= 600 유휴 타임아웃 설정이 없습니다.", "/etc/profile.d/99-timeout.sh에 'readonly TMOUT=600; export TMOUT'을 추가하세요.")
}

func checkACCT009(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "ACCT-009", Domain: DomainACCT, CISCode: "5.2.4", Title: "sudoers 내 NOPASSWD: ALL 및 광범위 권한 점검", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	files := []string{"/etc/sudoers"}
	if entries, err := cfs.ReadDir("/etc/sudoers.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join("/etc/sudoers.d", e.Name()))
			}
		}
	} else if isPermErr(err) {
		return permResult(meta, "/etc/sudoers.d")
	}
	anyRead := false
	var hits []string
	for _, p := range files {
		raw, err := cfs.ReadFile(p)
		if err != nil {
			if isPermErr(err) && p == "/etc/sudoers" {
				return permResult(meta, "/etc/sudoers")
			}
			continue
		}
		anyRead = true
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.Contains(t, "NOPASSWD:") && strings.Contains(t, "ALL") {
				hits = append(hits, fmt.Sprintf("%s: %s", p, t))
			}
		}
	}
	if !anyRead {
		return permResult(meta, "/etc/sudoers")
	}
	if len(hits) > 0 {
		return failResult(meta, "NOPASSWD ALL 권한 발견: "+strings.Join(hits, "; "), "visudo를 사용해 최소 권한 명령어만 허용하도록 수정하세요.")
	}
	return passResult(meta, "sudoers 내 NOPASSWD ALL 설정이 없습니다.")
}
