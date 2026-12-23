// =======================================
// @author : parkjunhong77@gmail.com
// @title : NET, SVC, LOG 도메인 OS 컴플라이언스 점검 규칙 (NET 8 + SVC 4 + LOG 4 = 16개)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/advisory"
	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

func netRules() []ruleFunc {
	return []ruleFunc{
		checkNET001, checkNET002, checkNET003, checkNET004,
		checkNET005, checkNET006, checkNET007, checkNET008,
	}
}

func svcRules() []ruleFunc {
	return []ruleFunc{checkSVC001, checkSVC002, checkSVC003, checkSVC004}
}

func logRules() []ruleFunc {
	return []ruleFunc{checkLOG001, checkLOG002, checkLOG003, checkLOG004}
}

func isServiceActive(ctx context.Context, runner sysenv.CommandRunner, unit string) bool {
	if runner == nil {
		return false
	}
	res := runner.Run(ctx, 5*time.Second, nil, "systemctl", "is-active", unit)
	return res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == "active"
}

func checkSysctlVal(cfs ComplianceFS, meta RuleMeta, path, expected, remediation string) CheckResult {
	raw, err := cfs.ReadFile(path)
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, path)
		}
		return passResult(meta, path+" 없음 (해당 없음)")
	}
	got := strings.TrimSpace(string(raw))
	if got == expected {
		return passResult(meta, fmt.Sprintf("%s = %s 양호", path, got))
	}
	return failResult(meta, fmt.Sprintf("%s = %s (권장: %s)", path, got, expected), remediation)
}

func checkNET001(ctx context.Context, _ ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-001", Domain: DomainNET, KISACode: "U-18", CISCode: "3.5.1", Title: "호스트 방화벽 활성 여부", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	for _, fw := range []string{"ufw", "firewalld", "nftables"} {
		if isServiceActive(ctx, runner, fw) {
			return passResult(meta, fmt.Sprintf("방화벽 서비스(%s) 활성", fw))
		}
	}
	return failResult(meta, "활성화된 호스트 방화벽(ufw/firewalld/nftables)이 감지되지 않았습니다.", "sudo ufw enable 또는 sudo systemctl enable --now firewalld를 실행하세요.")
}

func checkNET002(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-002", Domain: DomainNET, KISACode: "U-20/22", CISCode: "2.2", Title: "위험 평문·레거시 리스닝 포트(21/23/512~514/69) 노출 여부", Severity: advisory.SeverityCritical, Profiles: []string{"kisa", "cis"}}
	risky := map[int]string{21: "FTP", 23: "Telnet", 69: "TFTP", 512: "rexec", 513: "rlogin", 514: "rsh"}
	var found []string
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := cfs.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" { // TCP_LISTEN
				continue
			}
			parts := strings.Split(f[1], ":")
			if len(parts) != 2 {
				continue
			}
			port, pErr := strconv.ParseInt(parts[1], 16, 32)
			if pErr == nil {
				if name, bad := risky[int(port)]; bad {
					found = append(found, fmt.Sprintf("%d(%s)", port, name))
				}
			}
		}
	}
	if len(found) > 0 {
		return failResult(meta, "위험 평문 리스닝 포트 발견: "+strings.Join(found, ", "), "해당 레거시 데몬을 중지·비활성화하고 SSH/SFTP로 대체하세요.")
	}
	return passResult(meta, "위험 평문 리스닝 포트가 없습니다.")
}

func checkNET003(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-003", Domain: DomainNET, CISCode: "3.1.1", Title: "IP 포워딩 비활성 (net.ipv4.ip_forward = 0)", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	return checkSysctlVal(cfs, meta, "/proc/sys/net/ipv4/ip_forward", "0", "sudo sysctl -w net.ipv4.ip_forward=0 (컨테이너 호스트는 예외 처리 가능)")
}

func checkNET004(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-004", Domain: DomainNET, CISCode: "3.2.8", Title: "SYN Flood 보호 (tcp_syncookies = 1)", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	return checkSysctlVal(cfs, meta, "/proc/sys/net/ipv4/tcp_syncookies", "1", "sudo sysctl -w net.ipv4.tcp_syncookies=1")
}

func checkNET005(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-005", Domain: DomainNET, CISCode: "3.2.7", Title: "역방향 경로 필터링 (rp_filter = 1)", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	return checkSysctlVal(cfs, meta, "/proc/sys/net/ipv4/conf/all/rp_filter", "1", "sudo sysctl -w net.ipv4.conf.all.rp_filter=1")
}

func checkNET006(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-006", Domain: DomainNET, CISCode: "3.2.2", Title: "ICMP Redirect 수신 차단 (accept_redirects = 0)", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	return checkSysctlVal(cfs, meta, "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "sudo sysctl -w net.ipv4.conf.all.accept_redirects=0")
}

func checkNET007(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-007", Domain: DomainNET, CISCode: "1.5.3", Title: "ASLR 활성화 (randomize_va_space = 2)", Severity: advisory.SeverityHigh, Profiles: []string{"cis"}}
	return checkSysctlVal(cfs, meta, "/proc/sys/kernel/randomize_va_space", "2", "sudo sysctl -w kernel.randomize_va_space=2")
}

func checkNET008(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "NET-008", Domain: DomainNET, CISCode: "1.5.1", Title: "커널 심볼/로그 노출 제한 (kptr_restrict>=1, dmesg_restrict=1)", Severity: advisory.SeverityLow, Profiles: []string{"cis"}}
	kRaw, kErr := cfs.ReadFile("/proc/sys/kernel/kptr_restrict")
	dRaw, dErr := cfs.ReadFile("/proc/sys/kernel/dmesg_restrict")
	if isPermErr(kErr) || isPermErr(dErr) {
		return permResult(meta, "/proc/sys/kernel/{kptr,dmesg}_restrict")
	}
	if kErr != nil || dErr != nil {
		return passResult(meta, "커널 노출 제한 파라미터 미지원 환경")
	}
	kVal, convErr := strconv.Atoi(strings.TrimSpace(string(kRaw)))
	dVal := strings.TrimSpace(string(dRaw))
	if convErr == nil && kVal >= 1 && dVal == "1" {
		return passResult(meta, fmt.Sprintf("kptr_restrict=%d, dmesg_restrict=%s 양호", kVal, dVal))
	}
	return failResult(meta, fmt.Sprintf("kptr_restrict=%s, dmesg_restrict=%s", strings.TrimSpace(string(kRaw)), dVal), "sudo sysctl -w kernel.kptr_restrict=1 kernel.dmesg_restrict=1")
}

func checkSVC001(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SVC-001", Domain: DomainSVC, KISACode: "U-22", CISCode: "5.1.2", Title: "/etc/crontab 권한 <= 0600", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	return checkFilePermMax(cfs, meta, "/etc/crontab", 0o600)
}

func checkSVC002(ctx context.Context, _ ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SVC-002", Domain: DomainSVC, KISACode: "U-19/23", CISCode: "2.1", Title: "불필요 레거시 서비스(finger/rsh/telnet/tftp) 비활성", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	var active []string
	for _, svc := range []string{"telnet", "telnet.socket", "rsh.socket", "rlogin.socket", "tftp.socket", "finger"} {
		if isServiceActive(ctx, runner, svc) {
			active = append(active, svc)
		}
	}
	if len(active) > 0 {
		return failResult(meta, "활성 레거시 서비스 발견: "+strings.Join(active, ", "), "sudo systemctl disable --now "+strings.Join(active, " "))
	}
	return passResult(meta, "불필요 레거시 서비스가 비활성 상태입니다.")
}

func checkSVC003(ctx context.Context, _ ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SVC-003", Domain: DomainSVC, KISACode: "U-24", CISCode: "2.2.7", Title: "불필요 NFS / RPC 서비스 비활성", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	for _, svc := range []string{"nfs-server", "rpcbind"} {
		if isServiceActive(ctx, runner, svc) {
			return failResult(meta, fmt.Sprintf("%s 서비스가 실행 중입니다.", svc), "불필요 시 sudo systemctl disable --now "+svc)
		}
	}
	return passResult(meta, "불필요 NFS/RPC 서비스가 비활성 상태입니다.")
}

func checkSVC004(ctx context.Context, _ ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "SVC-004", Domain: DomainSVC, KISACode: "U-29", CISCode: "2.2.1", Title: "시간 동기화 데몬(chronyd/timesyncd/ntpd) 동작 여부", Severity: advisory.SeverityLow, Profiles: []string{"kisa", "cis"}}
	for _, svc := range []string{"chronyd", "chrony", "systemd-timesyncd", "ntpd", "ntp"} {
		if isServiceActive(ctx, runner, svc) {
			return passResult(meta, fmt.Sprintf("시간 동기화 데몬(%s) 활성", svc))
		}
	}
	return failResult(meta, "동작 중인 시간 동기화 데몬이 없습니다.", "chronyd 또는 systemd-timesyncd를 활성화하세요.")
}

func checkLOG001(ctx context.Context, _ ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "LOG-001", Domain: DomainLOG, KISACode: "U-43", CISCode: "4.1.1", Title: "auditd 서비스 설치 및 활성 상태", Severity: advisory.SeverityHigh, Profiles: []string{"kisa", "cis"}}
	if isServiceActive(ctx, runner, "auditd") {
		return passResult(meta, "auditd 서비스 활성")
	}
	return failResult(meta, "auditd 서비스가 비활성 또는 미설치 상태입니다.", "sudo systemctl enable --now auditd")
}

func checkLOG002(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "LOG-002", Domain: DomainLOG, CISCode: "4.1.4", Title: "핵심 감사 규칙(/etc/passwd, shadow, sudoers) 등록 여부", Severity: advisory.SeverityMedium, Profiles: []string{"cis"}}
	entries, err := cfs.ReadDir("/etc/audit/rules.d")
	if err != nil {
		if isPermErr(err) {
			return permResult(meta, "/etc/audit/rules.d")
		}
		return failResult(meta, "/etc/audit/rules.d 디렉토리가 없습니다.", "auditd 설치 후 /etc/passwd, /etc/shadow, /etc/sudoers 감시 규칙을 등록하세요.")
	}
	var all strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if raw, rErr := cfs.ReadFile("/etc/audit/rules.d/" + e.Name()); rErr == nil {
			all.Write(raw)
			all.WriteByte('\n')
		} else if isPermErr(rErr) {
			return permResult(meta, "/etc/audit/rules.d/"+e.Name())
		}
	}
	txt := all.String()
	if strings.Contains(txt, "/etc/passwd") && strings.Contains(txt, "/etc/shadow") && strings.Contains(txt, "/etc/sudoers") {
		return passResult(meta, "핵심 감사 규칙(/etc/passwd, shadow, sudoers) 등록 확인")
	}
	return failResult(meta, "핵심 감사 규칙이 일부 누락되었습니다.", "/etc/audit/rules.d/secaudit.rules에 -w /etc/passwd -p wa 등 규칙을 추가하세요.")
}

func checkLOG003(ctx context.Context, cfs ComplianceFS, runner sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "LOG-003", Domain: DomainLOG, KISACode: "U-43", CISCode: "4.2.1", Title: "rsyslog 또는 영속 systemd-journald 활성", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	if isServiceActive(ctx, runner, "rsyslog") {
		return passResult(meta, "rsyslog 서비스 활성")
	}
	if info, err := cfs.Stat("/var/log/journal"); err == nil && info.IsDir() {
		return passResult(meta, "영속 systemd-journald(/var/log/journal) 확인")
	}
	return failResult(meta, "rsyslog 또는 영속 journald가 확인되지 않았습니다.", "rsyslog를 활성화하거나 /var/log/journal 영속 저장을 구성하세요.")
}

func checkLOG004(_ context.Context, cfs ComplianceFS, _ sysenv.CommandRunner) CheckResult {
	meta := RuleMeta{RuleID: "LOG-004", Domain: DomainLOG, KISACode: "U-11", CISCode: "4.2.3", Title: "/var/log 보안 로그(auth.log/secure) 권한 <= 0640", Severity: advisory.SeverityMedium, Profiles: []string{"kisa", "cis"}}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if _, err := cfs.Stat(p); err == nil {
			return checkFilePermMax(cfs, meta, p, 0o640)
		} else if isPermErr(err) {
			return permResult(meta, p)
		}
	}
	return passResult(meta, "auth.log/secure 파일이 존재하지 않아 해당 없음")
}
