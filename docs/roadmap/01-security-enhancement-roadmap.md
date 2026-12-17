# 🛡️ `secaudit` 보안 강화 기능 청사진 및 중장기 개발계획서 (`v1.1.0` ~ `v3.0.0`)

> **문서 성격**: `secaudit`의 향후 모든 기능 개선·확장을 위한 기준 개발계획서 (Master Development Plan)  
> **기준 베이스라인**: `v1.0.0` (`42ba83a`, Go 1.24+, `CGO_ENABLED=0`, Hybrid CLI + `tcell/v2` TUI)  
> **작성일**: 2026-12-17

---

## 1. 전략적 비전 및 설계 불변식 (Vision & Invariants)

`secaudit v1.0.0`은 기존 `patch-info`의 강점인 **"벤더 권고 정밀 버전 비교 + 블록 단위 체인지로그 증적 추출"**을 Go 단일 정적 바이너리로 계승하고, 능동 전체 스캔·이력/Diff·6종 Export·5탭 Interactive TUI를 완성했습니다.

향후 `secaudit`은 단순 패키지 패치 점검 도구를 넘어 **"폐쇄망·온프레미스·클라우드 Linux/macOS 서버의 패치·설정·런타임·공급망 보안을 단일 바이너리로 진단하고 법적/감사 효력을 갖춘 증적을 생산하는 신뢰성 최우선 보안 감사 플랫폼"**으로 진화합니다.

### 1.1 절대 설계 불변식 (Non-Negotiable Invariants)
모든 후속 버전 개발 시 아래 5가지 원칙은 예외 없이 준수합니다.

1. **Read-Only 절대 안전성**: 점검 대상 시스템의 파일·패키지·방화벽·서비스 상태를 절대 변경하지 않습니다. 조치 명령어는 항상 참고용 가이드/스크립트 초안 생성까지만 수행합니다.
2. **Zero-Dependency 단일 정적 바이너리 (`CGO_ENABLED=0`)**: 폐쇄망·최소 OS·컨테이너 호스트 어디서나 별도 런타임(Python, C 라이브러리, 외부 DB 데몬) 없이 즉시 실행됩니다.
3. **Hybrid CLI + TUI 동등성**: 모든 신규 점검 모듈과 출력 기능은 Headless CLI(Cron/Ansible/CI/CD)에서 100% 자동화 가능해야 하며, 동일한 `AuditReport` 도메인 모델 위에서 TUI 워크벤치로 시각화됩니다.
4. **Non-root 우아한 저하(Graceful Degradation)**: 일반 계정 실행 시 권한이 필요한 항목(예: `/etc/shadow`, `auditd` 규칙, 타 프로세스 `/proc/*/maps`)은 전체 실행을 중단하지 않고 `permission_required` 상태로 명확히 분리 보고합니다.
5. **하위 호환성 & 품질 게이트**: `AuditReport` JSON 스키마의 하위 호환성, Long Option 전용 CLI 규약, `gofmt`, 오류 무시(`_ =`) 금지, `go vet`, `go test -race`, 4개 플랫폼 정적 번들 검증을 모든 릴리스의 필수 게이트로 유지합니다.

---

## 2. 전체 진화 아키텍처 로드맵

```mermaid
flowchart LR
    P1["v1.0.0 (완료)<br>OS 패치·권고·CVE 감사<br>네이티브 버전·체인지로그<br>Hybrid CLI + 5탭 TUI"]
    P2A["v1.1.0 (Phase 2A)<br>Air-gapped 오프라인 DB<br>CISA KEV + EPSS<br>미재시작 프로세스/커널 탐지"]
    P2B["v1.2.0 (Phase 2B)<br>Policy-as-Code<br>Ed25519 증적 서명<br>멀티호스트 통합 뷰"]
    P3["v2.0.0 (Phase 3)<br>KISA / CIS OS 컴플라이언스<br>하드닝 진단 모듈<br>종합 보안 점수(0~100)"]
    P4["v2.1~2.2 (Phase 4)<br>FIM-Lite 변조 탐지<br>TLS 인증서·시크릿 점검<br>SBOM·컨테이너 보안"]
    P5["v3.0.0 (Phase 5)<br>Agentless SSH Fleet<br>Prometheus Exporter<br>알림 웹훅 연동"]

    P1 --> P2A --> P2B --> P3 --> P4 --> P5
```

---

## 3. 단계별 상세 개발계획 (Phased Development Plan)

---

### 📦 Phase 2A (`v1.1.0`): 폐쇄망 오프라인 DB & 실효 위험 우선순위화

> **목표**: 외부 인터넷이 완전히 차단된 폐쇄망 운영 서버에서도 전수 CVE/권고 감사를 수행하고, "이론상 위험"이 아닌 **"실제 악용·실행 중인 취약점"**을 최우선으로 식별합니다.

#### 핵심 기능 명세
1. **Air-gapped 오프라인 취약점 DB 번들 (`src/internal/offlinedb/`)**
   - 인터넷 PC에서 벤더 메타데이터(Ubuntu USN/OVAL, Debian Security Tracker, Red Hat CSAF VEX, Alpine Secfixes, Arch Tracker)와 NVD/CISA KEV/EPSS 스냅샷을 수집해 단일 압축 번들(`secaudit-db-YYYYMMDD.tar.zst` + `SHA256SUMS`)로 생성.
   - 폐쇄망 서버에 번들을 반입(`--db-import`)하면 `--offline` 모드에서도 전체 패키지 대상 CVE/권고 전수 매칭 가능.
   - DB 신선도(Staleness) 경고: DB 스냅샷이 설정 일수(기본 14일) 이상 경과 시 보고서 메타데이터 및 TUI 헤더에 경고 배지 표시.
2. **실효 위험 점수(Effective Risk Score) — CISA KEV & EPSS 결합 (`src/internal/risk/`)**
   - 단순 CVSS v3 점수만으로는 수십 건의 High 취약점 중 무엇을 먼저 패치해야 할지 판단하기 어렵습니다.
   - **CISA KEV (Known Exploited Vulnerabilities)** 등재 여부 + **EPSS (Exploit Prediction Scoring System)** 백분위 + **네트워크 노출/실행 중 여부**를 조합하여 `P0(긴급) ~ P3(낮음)` 우선순위와 0~100 실효 위험 점수를 산출.
   - TUI `[1] Findings`에 `[🔥 KEV]` 필터 및 위험도순 정렬 추가.
3. **패치 후 미재시작 서비스·커널 탐지 (`src/internal/runtimecheck/`)**
   - 실무 보안 점검의 가장 큰 맹점인 **"보안 패치를 설치했지만 데몬 재시작 또는 서버 재부팅을 하지 않아 취약한 구버전 바이너리/커널이 메모리에 상주 중인 상태"**를 정밀 탐지합니다.
   - **커널 불일치 탐지**: 현재 실행 중인 커널(`uname -r`)과 설치된 최신 커널 패키지(`/boot/vmlinuz-*`, `dpkg`/`rpm`)를 비교하여 재부팅 필요 여부 보고.
   - **공유 라이브러리 삭제 매핑 탐지**: `/proc/<pid>/maps`에서 `(deleted)`로 표시된 보안 업데이트 대상 `.so`/바이너리를 점유 중인 프로세스 및 systemd 서비스 목록 식별(Read-Only, Non-root 시 본인 소유 프로세스 점검 + 권한 제한 고지).

#### 신규 CLI 옵션 (Long Option 전용)
- `--db-sync`: 공식 벤더/KEV/EPSS 피드로부터 로컬 오프라인 DB 갱신
- `--db-export <파일>`: 폐쇄망 반입용 오프라인 DB 번들 파일 생성
- `--db-import <파일>`: 오프라인 DB 번들 검증(SHA-256) 및 로컬 등록
- `--db-path <경로>`: 사용자 지정 오프라인 DB 경로 사용
- `--check-restart`: 패치 적용 후 미재시작 프로세스 및 커널 재부팅 필요 여부 점검 포함

#### 완료 기준 (Definition of Done)
- [ ] 폐쇄망 시뮬레이션(네트워크 단절 환경)에서 `--db-import` 후 `--scan --offline`으로 1,000개 패키지 전수 매칭 2초 이내 완료
- [ ] CISA KEV 등재 CVE에 대해 TUI/HTML/Markdown/JSON 보고서에 `[KEV]` 배지 및 `effective_risk_score` 정상 출력
- [ ] Mock `/proc` 픽스처 기반 미재시작 데몬 및 커널 불일치 단위 테스트 통과 (`go test -race`)

---

### 🏛️ Phase 2B (`v1.2.0`): 감사 거버넌스 · 암호학적 증적 신뢰성 · 다중 호스트 통합

> **목표**: 단일 호스트 결과 출력을 넘어 **조직 보안 정책(Policy-as-Code)**을 강제하고, 외부/규제 감사에 즉시 제출 가능한 **서명된 증적 패키지** 및 **수십~수백 대 서버 통합 분석 뷰**를 제공합니다.

#### 핵심 기능 명세
1. **Policy-as-Code 정책 엔진 (`src/internal/policy/`)**
   - 선언적 정책 파일(`~/.config/secaudit/policy.yaml` 또는 `--policy <path>`) 지원:
     - **차단/경고 게이트**: 예) `KEV 등재 미조치 ≥ 1건 즉시 실패`, `Critical 7일 초과 미조치 실패`, `High 30일 초과 미조치 실패`
     - **중앙 관리 예외(Waiver) 정의**: 특정 CVE/권고에 대한 승인 사유, 담당자, 티켓 번호, 만료일(`expires_at`) 정의 → 만료 7일 전 경고, 만료 시 자동으로 `action_required` 재승격
     - **패키지/환경 스코프**: `prod`/`staging`/`dev` 환경 태그별 차등 임계치 적용
2. **Ed25519 디지털 서명 및 원클릭 감사 증적 패키지 (`src/internal/evidence/`)**
   - `v1.0.0`의 SHA-256 해시에 더해 선택적 **Ed25519 키쌍 생성(`--keygen`) · 보고서 서명(`--sign <key>`) · 서명 검증(`--verify-report <report.json> --pubkey <pub>`)** 제공 (순수 Go `crypto/ed25519` 사용, 외부 의존성 0).
   - `--bundle-evidence <out.tar.gz>`: `report.json` + `report.html` + `report.csv` + `report.txt` + `changelogs/` + `SHA256SUMS` + `report.json.sig`를 하나의 공식 제출용 감사 아카이브로 패키징.
3. **다중 호스트 통합 분석 (`--aggregate <dir>`) & Fleet TUI 뷰**
   - Ansible/Cron/SSH로 여러 서버에서 수집한 `*.json` 보고서 디렉토리를 읽어 전사 단위 통합 현황 산출.
   - **통합 뷰 제공 지표**:
     - 호스트별 위험 등급 히트맵 (호스트명 / OS / Critical / High / KEV / 미재시작 / 최종 점검 시각)
     - 전사 공통 미조치 취약점 Top-N (영향 호스트 수 및 호스트 목록 드릴다운)
     - 경영진 보고용 통합 단일 HTML 대시보드 & 전사 관리대장 통합 CSV Export

#### 신규 CLI 옵션
- `--policy <경로>`: Policy-as-Code 파일 적용 및 정책 위반 시 종료 코드 `2` 반환
- `--keygen <경로>`: Ed25519 증적 서명 키쌍 생성 (`0600`)
- `--sign <개인키>` / `--verify-report <파일> --pubkey <공개키>`: 감사 보고서 서명 및 위변조/서명 검증
- `--bundle-evidence <경로.tar.gz>`: 다중 포맷 + 무결성 + 서명 통합 감사 증적 아카이브 생성
- `--aggregate <디렉토리>`: 다중 호스트 JSON 보고서 통합 분석 (TTY 시 Fleet TUI, `--output` 시 통합 보고서 생성)

#### 완료 기준 (Definition of Done)
- [ ] 만료된 Waiver가 정책 평가 시 자동으로 `action_required`로 복원됨을 단위 테스트로 검증
- [ ] 서명된 보고서의 1바이트 변조 시 `--verify-report`가 명확한 실패(exit code 1) 반환
- [ ] 100대 호스트 모의 JSON 보고서 통합 로딩 및 HTML/CSV Export 1초 이내 처리 검증

---

### 🔒 Phase 3 (`v2.0.0`): OS 보안 컴플라이언스 & 시스템 하드닝 진단 (`AuditModule`)

> **목표**: `v1.0.0`에 선반영한 `AuditModule` 인터페이스를 본격 구현하여 **`secaudit`을 패치 감사 + OS 보안 설정 진단을 아우르는 올인원 호스트 보안 점검 도구**로 완성합니다. 상세 점검 항목 42종 명세는 [02-compliance-catalog-kisa-cis.md](02-compliance-catalog-kisa-cis.md)를 참조합니다.

#### 핵심 기능 명세
1. **프로파일 기반 선택 실행 (`--profile`)**
   - `--profile patch` (기본, 기존 100% 호환)
   - `--profile kisa` (KISA 주요정보통신기반시설 Linux 기술적 취약점 분석·평가 기준 핵심 항목)
   - `--profile cis` (CIS Distribution Independent Linux Benchmark Level 1/2 핵심 항목)
   - `--profile all` 또는 `--profile patch,kisa,cis` (복합 종합 진단)
2. **6대 OS 하드닝 점검 도메인 (`src/internal/compliance/`)**
   - **계정 · 인증 · 권한 상승**: UID 0 중복 계정, 빈 패스워드, 패스워드 정책(`/etc/login.defs`, PAM `pwquality`/`faillock`), `sudoers` `NOPASSWD`/광범위 권한, 휴면 계정
   - **SSH 서비스 하드닝**: `/etc/ssh/sshd_config` + `sshd_config.d/*.conf` 통합 파서 (`PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, 취약 `Ciphers`/`MACs`/`KexAlgorithms`, `X11Forwarding`, `ClientAliveInterval`)
   - **파일 시스템 · 권한**: 핵심 시스템 파일 권한(`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`, `/etc/crontab`, `/boot/grub*`), 불필요 SUID/SGID, World-Writable 파일/Sticky bit, `/tmp`·`/var/tmp` 마운트 옵션(`noexec`, `nosuid`, `nodev`)
   - **네트워크 · 방화벽 · 커널(`sysctl`)**: 활성 방화벽(`ufw`/`firewalld`/`nftables`/`iptables`) 기본 정책, 리스닝 소켓(`/proc/net/tcp*`, `ss`)과 비인가/평문 포트(`21/23/512~514`), 핵심 보안 `sysctl` 파라미터(`ip_forward`, `rp_filter`, `tcp_syncookies`, `randomize_va_space`, `dmesg_restrict`, `kptr_restrict`, `accept_redirects`)
   - **서비스 · 스케줄러**: 불필요 레거시 서비스(`telnet`, `rsh`, `tftp`, `avahi`, `cups` 서버 노출 여부), `/etc/cron*`·systemd timer 권한 점검
   - **감사 · 로깅**: `auditd` 실행 및 핵심 규칙(`/etc/passwd`, `/etc/sudoers`, 권한 변경 감시), `rsyslog`/`journald` 영속 저장 및 `/var/log` 권한
3. **종합 보안 점수(Security Posture Score, 0~100) 및 TUI `[6] Compliance` 뷰**
   - 도메인별 가중치 기반 점수 및 등급(`A+ ~ F`) 산출, HTML/Markdown/TUI 대시보드 시각화.
   - 모든 실패 항목에 대해 **안전한 수정 가이드(설정 예시·명령어)** 제공 (Read-Only 유지).

#### 완료 기준 (Definition of Done)
- [ ] KISA / CIS 핵심 40개 이상 항목에 대해 양호/취약/권한필요 Golden Fixture 테스트 완비
- [ ] Non-root 실행 시 `/etc/shadow` 등 권한 부족 항목이 크래시 없이 `permission_required`로 분리됨을 확인
- [ ] Ubuntu 24.04 및 Rocky 9 컨테이너/호스트 실전 프로파일 검증 통과

---

### 🧬 Phase 4 (`v2.1.0` ~ `v2.2.0`): 런타임 무결성 · 인증서/시크릿 · SBOM · 컨테이너 보안

> **목표**: 패치와 설정을 넘어 **파일 변조(침해 흔적), 인증서 만료, 자격증명 노출, 소프트웨어 공급망(SBOM) 및 컨테이너 런타임 보안**까지 커버리지를 확장합니다.

#### `v2.1.0`: 무결성(FIM-Lite) · TLS 인증서 · 시크릿 노출 점검
1. **패키지 기반 파일 무결성 검증 (`src/internal/fim/`)**
   - `dpkg --verify` / `rpm -Va` 결과를 파싱하여 시스템 바이너리(`/usr/bin`, `/usr/sbin`, `/lib*`)의 MD5/SHA256 변조·권한 변경을 탐지 (설정 파일 변경과 실행 바이너리 변조를 명확히 구분해 오탐 최소화).
   - 경량 기준선 해시 스냅샷(`--fim-init`, `--fim-check`)으로 핵심 디렉토리(`/etc`, `/usr/local/bin`)의 변조 추적.
2. **TLS / X.509 인증서 보안 점검 (`src/internal/certcheck/`)**
   - 로컬 인증서 경로(`/etc/ssl`, `/etc/letsencrypt`, `/etc/nginx`, `/etc/apache2`, 사용자 지정 `--cert-dirs`) 및 로컬 리스닝 TLS 포트 스캔.
   - 만료 임박(30일 경고 / 7일 위험 / 이미 만료), 자체 서명, 약한 키 길이(RSA < 2048bit), SHA-1 서명, 취약 프로토콜(TLS 1.0/1.1) 탐지.
3. **설정 파일 시크릿 및 키 권한 노출 점검 (`src/internal/secretcheck/`)**
   - `~/.ssh/id_*` 개인키 권한(`0600` 위반) 및 암호 미설정(Unencrypted Private Key) 탐지.
   - 지정 디렉토리 내 `.env`, 클라우드 자격증명(`~/.aws/credentials`, `~/.kube/config`, `*.pem`, `*.key`) 권한 과다 노출 및 하드코딩 토큰 패턴 탐지.
   - **절대 마스킹 원칙**: 탐지된 시크릿 원문은 메모리에서 즉시 폐기하고 보고서에는 파일 경로·라인 번호·규칙명만 기록합니다.

#### `v2.2.0`: SBOM 생성 · 앱 Lockfile · 로컬 컨테이너 보안 진단
1. **호스트 SBOM 생성 (`--format cyclonedx | spdx`)**
   - 설치된 OS 패키지 인벤토리를 **CycloneDX 1.5 JSON** 및 **SPDX 2.3 JSON** 표준 포맷으로 즉시 출력하여 공급망 보안 규제 대응.
2. **애플리케이션 의존성 Lockfile 스캔 (`--scan-path <dir>`)**
   - 지정 프로젝트/배포 디렉토리의 `go.mod`, `package-lock.json`, `requirements.txt`, `pom.xml`, `Cargo.lock`을 파싱하여 OSV(Open Source Vulnerabilities) / 오프라인 DB와 대조.
3. **로컬 Docker / Podman 컨테이너 보안 설정 진단 (`container` 모듈)**
   - 동일 저자의 `dockmon` 생태계와 자연스럽게 연계: 실행 중 컨테이너의 `--privileged`, `root` UID 실행, 위험 Linux Capability(`SYS_ADMIN`, `NET_ADMIN`), 호스트 네임스페이스 공유(`--net=host`, `--pid=host`), Docker 소켓(`/var/run/docker.sock`) 마운트, 읽기 전용 루트 파일시스템 미적용 등을 Read-Only로 진단.

---

### 🌐 Phase 5 (`v3.0.0`): Agentless SSH Fleet 오케스트레이션 & 관측성 연동

> **목표**: 대규모 운영 환경에서 서버별 에이전트 설치·유지보수 부담 없이 중앙에서 전사 서버를 일괄 감사하고, 기존 모니터링/알림 체계와 실시간 통합합니다.

#### 핵심 기능 명세
1. **Agentless SSH Fleet Audit (`--inventory hosts.yaml`)**
   - 기존 `~/.ssh/config` 및 SSH Agent 인증을 재사용하여 원격 다중 서버에 동시 접속(워커 풀 제한), 원격 `secaudit` 실행 또는 순수 Read-Only 원격 명령 수집 후 중앙 `AuditReport` 취합.
   - TUI 내 실시간 멀티호스트 진행 현황 및 Fleet 통합 대시보드 연동.
2. **모니터링 · 알림 연동 (`src/internal/notify/`)**
   - **Prometheus Textfile Exporter (`--format prom`)**: Node Exporter `textfile_collector` 디렉토리로 `secaudit_findings_total{severity,status}`, `secaudit_kev_open`, `secaudit_compliance_score`, `secaudit_reboot_required` 메트릭 출력 → Grafana 대시보드 및 Alertmanager 즉시 연계.
   - **Webhook 알림 (`--notify-webhook <url>`)**: 신규 Critical/KEV 취약점 발생 또는 정책 위반 시에만 Slack / Microsoft Teams / Mattermost / 일반 JSON Webhook으로 요약 전송(중복 알림 억제).

---

## 4. 우선순위 및 리스크 관리 매트릭스

| 우선순위 | 항목 | 보안 효과 | 구현 난이도 | 선행 의존성 | 목표 버전 |
| :---: | :--- | :---: | :---: | :--- | :---: |
| **P0** | Air-gapped 오프라인 취약점 DB 번들 | ⭐⭐⭐⭐⭐ | 중 | 없음 | `v1.1.0` |
| **P0** | 패치 후 미재시작 프로세스·커널 탐지 | ⭐⭐⭐⭐⭐ | 낮음~중 | 없음 | `v1.1.0` |
| **P0** | CISA KEV + EPSS 실효 위험 우선순위화 | ⭐⭐⭐⭐⭐ | 낮음 | 오프라인 DB 피드 | `v1.1.0` |
| **P1** | Policy-as-Code (`policy.yaml`) & Waiver 만료 관리 | ⭐⭐⭐⭐⭐ | 중 | 없음 | `v1.2.0` |
| **P1** | Ed25519 증적 서명 & 통합 감사 패키지 | ⭐⭐⭐⭐ | 낮음 | `AuditReport v1` | `v1.2.0` |
| **P1** | 다중 호스트 JSON 통합 뷰 (`--aggregate`) | ⭐⭐⭐⭐⭐ | 중 | 없음 | `v1.2.0` |
| **P1** | KISA / CIS OS 컴플라이언스 모듈 (`AuditModule`) | ⭐⭐⭐⭐⭐ | 높음 | `AuditModule` 규격 | `v2.0.0` |
| **P2** | FIM-Lite (`dpkg --verify` / `rpm -Va`) | ⭐⭐⭐⭐ | 낮음~중 | `sysenv` | `v2.1.0` |
| **P2** | TLS 인증서 만료 & 시크릿 권한 노출 점검 | ⭐⭐⭐⭐ | 중 | `AuditModule` | `v2.1.0` |
| **P2** | SBOM(CycloneDX/SPDX) & 컨테이너 보안 진단 | ⭐⭐⭐⭐ | 중 | `sysenv`, `report` | `v2.2.0` |
| **P3** | Agentless SSH Fleet & Prometheus/Webhook 연동 | ⭐⭐⭐⭐ | 높음 | `--aggregate`, `policy` | `v3.0.0` |

---

## 5. 스키마 및 하위 호환성 진화 정책

- `AuditReport` JSON 스키마는 **`schema_version` 시맨틱 버전 관리**를 따릅니다:
  - `1.0` (`v1.0.0`): 패치 감사 코어, `findings`, `packages`, `changelog_evidence`, `integrity.sha256`
  - `1.1` (`v1.1.0` ~ `v1.2.0`): **선택 필드(omitempty) 추가만 허용** — `risk` (`kev`, `epss`, `effective_score`), `restart_status`, `policy_result`, `integrity.ed25519_sig` (기존 `v1.0` 리포트와 100% 역방향 호환)
  - `2.0` (`v2.0.0`): `compliance_summary` (도메인별 점수·등급) 및 `findings[].compliance` 메타데이터(KISA/CIS 코드, `permission_required` 상태) 확장, `v1.x` 보고서 자동 마이그레이션 로더 제공
- 모든 마이너/메이저 릴리스에서 기존 `v1.0.0` 샘플 JSON 픽스처를 `--view` 및 `--diff`로 로드하는 **역방향 호환 회귀 테스트**를 CI에 필수 유지합니다.
