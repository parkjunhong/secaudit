# 📋 OS 보안 컴플라이언스 점검 항목 카탈로그 (KISA · CIS Linux)

> **문서 구분**: Spec  
> **기준 버전**: `v2.1.0`  
> **최종 갱신일**: 2026-12-31  
> **원본(SSOT) 저장소**: `secaudit`

> **구현 패키지**: `src/internal/compliance/`  
> **참조 표준**: KISA 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (Unix/Linux), CIS Distribution Independent Linux Benchmark v2.0  
> **실행 원칙**: 100% Read-Only 점검, Non-root 실행 시 권한 부족 항목은 `permission_required`로 안전 분리

---

## 1. 점검 도메인 및 가중치 설계

`--profile kisa` 또는 `--profile cis` 실행 시 아래 6개 도메인의 결과를 집계하여 **종합 보안 점수(0~100)** 및 등급을 산출합니다.

| 도메인 코드 | 도메인명 | 가중치 | 핵심 점검 초점 |
| :---: | :--- | :---: | :--- |
| `ACCT` | 계정 · 인증 · 권한 상승 | **25%** | UID 0 중복, 빈 패스워드, 패스워드 정책, `sudoers`, 계정 잠금 |
| `SSH` | SSH 원격 접속 하드닝 | **20%** | root 로그인, 비밀번호 인증, 취약 암호/KEX, 세션 타임아웃 |
| `FS` | 파일 시스템 · 중요 권한 | **20%** | `/etc/passwd`·`shadow`·`sudoers` 권한, SUID/SGID, World-Writable, 마운트 옵션 |
| `NET` | 네트워크 · 방화벽 · 커널(`sysctl`) | **15%** | 활성 방화벽, 리스닝 포트, 레거시 평문 프로토콜, 커널 네트워크 보호 |
| `SVC` | 서비스 · 스케줄러 | **10%** | 불필요 데몬, `cron`/systemd timer 권한 |
| `LOG` | 로깅 · 감사(`auditd`) | **10%** | `auditd` 활성화/핵심 규칙, `rsyslog`/`journald` 영속성, 로그 파일 권한 |

- **등급 기준**: `A+` (95~100) / `A` (90~94) / `B` (80~89) / `C` (70~79) / `D` (60~69) / `F` (< 60)
- **권한 부족(`permission_required`) 처리**: 분모에서 제외하되 보고서에 `미점검(권한 필요): N건`과 `sudo secaudit --profile ...` 안내를 명시하여 점수가 과대평가되지 않도록 투명하게 표시합니다.

---

## 2. 상세 점검 항목 카탈로그 (핵심 42개 항목)

### 2.1 계정 · 인증 · 권한 상승 (`ACCT`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 점검 대상 (Read-Only) | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `ACCT-001` | U-44 | 6.2.5 | `root` 외 UID 0 중복 계정 존재 여부 | Critical | `/etc/passwd` | ✅ |
| `ACCT-002` | U-02 | 5.4.1 | 패스워드 복잡도(길이·문자군) 정책 적용 | High | `/etc/security/pwquality.conf`, `/etc/pam.d/*` | ✅ |
| `ACCT-003` | U-03 | 5.3.2 | 로그인 실패 임계치 계정 잠금 (`faillock`/`tally2`) | High | `/etc/security/faillock.conf`, `/etc/pam.d/*` | ✅ |
| `ACCT-004` | U-04 | 6.2.1 | 쉐도우 패스워드 사용 및 빈 패스워드 계정 차단 | Critical | `/etc/passwd`, `/etc/shadow` | 🔒 Root 필요 |
| `ACCT-005` | U-46/47 | 5.5.1 | 패스워드 최소/최대 사용 기간 (`PASS_MAX_DAYS <= 90`) | Medium | `/etc/login.defs` | ✅ |
| `ACCT-006` | U-45 | 5.6 | `su` 명령어 사용 그룹 제한 (`pam_wheel`) | Medium | `/etc/pam.d/su`, `/bin/su` 권한 | ✅ |
| `ACCT-007` | U-52 | 6.2.15 | 중복 UID 및 셸이 부여된 시스템 계정 점검 | Medium | `/etc/passwd` | ✅ |
| `ACCT-008` | U-54 | 5.5.5 | 셸 유휴 세션 타임아웃 (`TMOUT <= 600`) | Low | `/etc/profile`, `/etc/profile.d/*` | ✅ |
| `ACCT-009` | - | 5.2.4 | `sudoers` 내 `NOPASSWD: ALL` 및 광범위 권한 점검 | High | `/etc/sudoers`, `/etc/sudoers.d/*` | 🔒 Root 필요 |

### 2.2 SSH 원격 접속 하드닝 (`SSH`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 판정 기준 (`sshd_config` + `sshd_config.d/*`) | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `SSH-001` | U-01 | 5.2.10 | Root 원격 로그인 차단 | Critical | `PermitRootLogin no` (또는 `prohibit-password`) | ✅ |
| `SSH-002` | - | 5.2.11 | 빈 패스워드 로그인 차단 | Critical | `PermitEmptyPasswords no` | ✅ |
| `SSH-003` | - | 5.2.12 | 키 기반 인증 강제(패스워드 인증 비활성 권장) | High | `PasswordAuthentication no` | ✅ |
| `SSH-004` | - | 5.2.7 | 최대 인증 시도 횟수 제한 | Medium | `MaxAuthTries <= 4` | ✅ |
| `SSH-005` | - | 5.2.13 | 취약 암호/MAC/KEX 알고리즘 배제 (CBC, RC4, SHA1, MD5) | High | `Ciphers`, `MACs`, `KexAlgorithms` 검사 | ✅ |
| `SSH-006` | - | 5.2.6 | X11 포워딩 비활성화 | Low | `X11Forwarding no` | ✅ |
| `SSH-007` | U-54 | 5.2.16 | SSH 유휴 세션 타임아웃 설정 | Medium | `ClientAliveInterval <= 300`, `ClientAliveCountMax <= 3` | ✅ |
| `SSH-008` | - | 5.2.1 | `/etc/ssh/sshd_config` 소유자 root 및 권한 `<= 0600` | High | `stat /etc/ssh/sshd_config` | ✅ |

### 2.3 파일 시스템 · 중요 권한 (`FS`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 판정 기준 | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `FS-001` | U-07 | 6.1.2 | `/etc/passwd` 소유자 `root`, 권한 `<= 0644` | High | `stat` | ✅ |
| `FS-002` | U-08 | 6.1.3 | `/etc/shadow` 소유자 `root`, 권한 `<= 0400`/`0640` | Critical | `stat` | ✅ |
| `FS-003` | U-09 | 6.1.4 | `/etc/hosts` 소유자 `root`, 권한 `<= 0644` | Medium | `stat` | ✅ |
| `FS-004` | U-12 | 6.1.10 | `/etc/services` 소유자 `root`, 권한 `<= 0644` | Low | `stat` | ✅ |
| `FS-005` | U-05 | 6.2.6 | `root` `PATH` 내 현재 디렉토리(`.`) 또는 `::` 미포함 | High | 환경변수 및 `/etc/profile` | ✅ |
| `FS-006` | U-13 | 6.1.13 | 허용목록(Allowlist) 외 비정상 SUID/SGID 바이너리 탐지 | High | 주요 시스템 경로 스캔 | ⚠️ 부분 가능 |
| `FS-007` | U-15 | 6.1.10 | Sticky Bit 없는 World-Writable 디렉토리 점검 | Medium | `/tmp`, `/var/tmp` 및 주요 경로 | ⚠️ 부분 가능 |
| `FS-008` | U-14 | 5.4.4 | 기본 `umask` 설정 (`022` 또는 `027`) | Low | `/etc/profile`, `/etc/login.defs` | ✅ |
| `FS-009` | - | 1.1.2 | `/tmp`, `/dev/shm`의 `nodev,nosuid,noexec` 마운트 옵션 | Medium | `/proc/mounts` | ✅ |

### 2.4 네트워크 · 방화벽 · 커널 하드닝 (`NET`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 판정 기준 | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `NET-001` | U-18 | 3.5.1 | 호스트 방화벽(`ufw`/`firewalld`/`nftables`/`iptables`) 활성 여부 | High | 서비스 상태 및 정책 조회 | ⚠️ 부분 가능 |
| `NET-002` | U-20/22 | 2.2 | 위험 평문·레거시 리스닝 포트(`21/23/512/513/514/69`) 노출 여부 | Critical | `/proc/net/tcp`, `/proc/net/tcp6` | ✅ |
| `NET-003` | - | 3.1.1 | IP 포워딩 비활성 (`net.ipv4.ip_forward = 0`, 라우터/컨테이너 호스트 예외) | Medium | `/proc/sys/net/ipv4/ip_forward` | ✅ |
| `NET-004` | - | 3.2.8 | SYN Flood 보호 (`net.ipv4.tcp_syncookies = 1`) | High | `/proc/sys/net/ipv4/tcp_syncookies` | ✅ |
| `NET-005` | - | 3.2.7 | 역방향 경로 필터링 (`net.ipv4.conf.all.rp_filter = 1`) | Medium | `/proc/sys/net/ipv4/conf/all/rp_filter` | ✅ |
| `NET-006` | - | 3.2.2 | ICMP Redirect 수신 차단 (`accept_redirects = 0`) | Medium | `/proc/sys/net/ipv4/conf/all/accept_redirects` | ✅ |
| `NET-007` | - | 1.5.3 | ASLR 활성화 (`kernel.randomize_va_space = 2`) | High | `/proc/sys/kernel/randomize_va_space` | ✅ |
| `NET-008` | - | 1.5.1 | 커널 심볼/로그 노출 제한 (`kptr_restrict >= 1`, `dmesg_restrict = 1`) | Low | `/proc/sys/kernel/*` | ✅ |

### 2.5 서비스 · 스케줄러 (`SVC`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 판정 기준 | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `SVC-001` | U-22 | 5.1.2 | `/etc/crontab`, `/etc/cron.*` 소유자 root 및 권한 제한 (`<= 0600`/`0700`) | Medium | `stat` | ✅ |
| `SVC-002` | U-19/23 | 2.1 | 불필요 레거시 서비스(`finger`, `rsh`, `rlogin`, `telnet`, `tftp`) 비활성 | High | `systemctl` / 패키지 설치 확인 | ✅ |
| `SVC-003` | U-24 | 2.2.7 | 불필요 NFS / RPC 서비스 외부 바인딩 점검 | Medium | 리스닝 포트 및 `systemctl` | ✅ |
| `SVC-004` | U-29 | 2.2.1 | 시간 동기화 데몬(`chronyd`/`systemd-timesyncd`/`ntpd`) 동작 여부 | Low | `systemctl is-active` | ✅ |

### 2.6 로깅 · 감사 (`LOG`)

| Rule ID | KISA | CIS | 점검 항목 | 심각도 | 판정 기준 | Non-root 가능 |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| `LOG-001` | U-43 | 4.1.1 | `auditd` 서비스 설치 및 활성 상태 | High | `systemctl is-active auditd` | ✅ |
| `LOG-002` | - | 4.1.4 | 핵심 감사 규칙(`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`) 등록 여부 | Medium | `/etc/audit/rules.d/*` 또는 `auditctl -l` | 🔒 Root 필요 |
| `LOG-003` | U-43 | 4.2.1 | `rsyslog` 또는 영속 `systemd-journald`(`/var/log/journal`) 활성 | Medium | 서비스 및 디렉토리 존재 여부 | ✅ |
| `LOG-004` | U-11 | 4.2.3 | `/var/log` 주요 보안 로그(`auth.log`/`secure`) 권한 `<= 0640` | Medium | `stat` | ✅ |

---

## 3. 구현 및 테스트 전략

1. **추상화 파일시스템 인터페이스 (`ComplianceFS`)**: 모든 규칙은 직접 `/etc/...`를 읽지 않고 `ReadFile`/`Stat`/`ReadDir` 인터페이스를 통해 조회하므로, OS 환경에 무관하게 100% 결정적(Deterministic) Golden Fixture 단위 테스트를 작성할 수 있습니다.
2. **예외(Waiver) 및 Policy 통합**: 패치 취약점과 동일한 `Finding` 도메인 모델을 사용하므로, 컨테이너 호스트의 `ip_forward = 1` 같은 정당한 환경 예외를 TUI `[n]` 모달이나 `policy.yaml`로 동일하게 관리할 수 있습니다.
3. **안전한 수정 가이드**: 각 규칙 실패 시 시스템 변경은 절대 수행하지 않고, 표준 수정 예시(예: `/etc/ssh/sshd_config.d/99-hardening.conf` 스니펫 + `sudo sshd -t && sudo systemctl reload sshd`)만 `Remediation` 필드로 제공합니다.
