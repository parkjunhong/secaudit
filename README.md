# 🛡️ secaudit (Security Audit)

> **OS 패키지 · 보안 권고(USN/DSA/DLA/RHSA/RLSA/ALSA/SUSE/ASA/CVE) 정밀 패치 감사 · 능동 스캔 · 증적 관리 Hybrid CLI + Interactive TUI 도구 (Go)**

`secaudit`은 기존 Python 기반 `patch-info`의 실전 감사 엔진(**벤더 권고 버전 비교 + 블록 단위 체인지로그 증적 추출 + Read-Only 절대 안전성**)을 Go 단일 정적 바이너리(`CGO_ENABLED=0`)로 전환하고, **능동 전체 스캔 · 폐쇄망 오프라인 DB(KEV/EPSS) · 미재시작 프로세스/커널 탐지 · Policy-as-Code · Ed25519 증적 서명 · KISA/CIS 42개 OS 컴플라이언스 · FIM/TLS/시크릿/SBOM/컨테이너 · Agentless SSH Fleet · 6탭 Interactive TUI 워크벤치 · 9종 포맷 Export**를 통합한 올인원 보안 감사 플랫폼입니다.

![secaudit Interactive TUI 워크벤치](docs/assets/tui-findings-overview.png)

> 📖 **TUI 상단 메뉴 · 6개 탭별 상세 사용법**은 **[`secaudit` Wiki — TUI User Guide](https://github.com/parkjunhong/secaudit/wiki/TUI-User-Guide)**를, **실전 CLI 운영 가이드 및 폐쇄망 운영**은 **[`secaudit` Wiki — CLI Enterprise Guide](https://github.com/parkjunhong/secaudit/wiki/CLI-Enterprise-Guide)**를 참조하세요. (`SECAUDIT Platform` 3-Tier 전체 통합 운영은 **[`secaudit-rest-api` Wiki](https://github.com/parkjunhong/secaudit-rest-api/wiki)**에서 관리합니다.)

---

## ✨ 주요 특징

1. **Hybrid CLI + Interactive TUI 아키텍처**
   - **Headless CLI**: Cron, Ansible, CI/CD(`--fail-on`), SSH 일괄 수집을 위한 무인 배치 모드와 기존 `patch-info` Long Option 100% 하위 호환.
   - **Interactive TUI 워크벤치 (`tcell/v2`)**: 6개 탭(`[1] Findings`, `[2] Packages`, `[3] New Audit`, `[4] History & Diff`, `[5] Export`, `[6] Compliance`), 좌우 Split-Pane 상세(탭별 폭 기억·최대화·경계선 드래그), 반응형 탭 바, 8종 필터(`🔥 KEV` 포함)·5종 정렬(`위험도순` 포함), 체인지로그 CVE 하이라이트, 감사자 소견/예외(Waiver) 편집, 4종 TrueColor 테마, 한글 2벌식 자모 단축키, 마우스 클릭/휠, 로컬+OSC52 클립보드 복사.
2. **순수 Go 네이티브 버전 비교 엔진 (Zero-Subprocess)**
   - 외부 프로세스(`dpkg --compare-versions`, `vercmp`) 호출 없이 인메모리로 Debian(`epoch:upstream-debian`, `~`), RPM(`EVR`, `~`, `^`), Alpine(`apk`), Arch(`alpm`) 버전을 고속 비교합니다.
   - 커널 다중 버전 공존 시 최신 설치 버전(`max`) 판별 및 바이너리·소스 패키지 1회 매핑 캐시를 계승합니다.
3. **전 배포판 벤더 어댑터 & 능동 스캔(`--scan`)**
   - **Ubuntu**: Canonical REST API + Ubuntu Pro(`pro fix --dry-run`) 폴백 + `apt-get -s` 보안 업데이트 능동 스캔
   - **Debian**: Debian Security Tracker JSON 공식 지원 (`DSA`/`DLA`/`CVE`)
   - **RHEL / Rocky / Alma / Fedora**: `dnf updateinfo` (온라인 + `-C` 로컬 캐시 폴백)
   - **openSUSE / SLES**: `zypper --xmlout list-patches` 및 `patch-info` 상태 정확 판별
   - **Arch Linux**: Arch Security Tracker API (`ASA`/`AVG`/`CVE`) + `arch-audit` 폴백
   - **Alpine Linux**: Alpine Secfixes JSON + `apk version`
   - **macOS**: `softwareupdate` 및 Homebrew 연동
4. **감사 증적 · 거버넌스 · KISA/CIS 컴플라이언스 · 9종 Export**
   - 표준 `AuditReport v2.1` JSON 스키마(`AgentIdentity` 자체 식별 블록 포함, `v1.x`/`v2.0` 역방향 호환) + **SHA-256 무결성 해시** + 선택적 **Ed25519 디지털 서명** 및 통합 감사 증적 번들(`--bundle-evidence`)
   - **Policy-as-Code (`policy.yaml`)** 차단 게이트·Waiver 만료 자동 복원, **KISA/CIS 6대 도메인 42개 항목** OS 하드닝 진단 및 종합 보안 점수(`0~100`, `A+~F`)
   - 파일 기반 로컬 이력 저장소 (`~/.local/share/secaudit/history/`), 시점 간 Diff(`+신규`, `-해결`, `=미조치지속 N일`) 및 다중 호스트 통합 분석(`--aggregate`, `--inventory`)
   - **9종 Export**: `TXT`, `JSON`, 자립형 `HTML` 대시보드, `Markdown`, Excel 호환 `CSV`, `SARIF 2.1.0`, **`CycloneDX 1.5`**, **`SPDX 2.3`**, **`Prometheus (.prom)`**
5. **폐쇄망(`--offline`) · 런타임·공급망 보안 & Read-Only 절대 안전성**
   - Air-gapped 오프라인 DB 번들(`.tar.gz` + `.sha256`), CISA KEV + EPSS 실효 위험 점수(`0~100`, `P0~P3`), 패치 후 미재시작 프로세스·커널 탐지(`--check-restart`)
   - FIM-Lite(`--fim-init`/`--fim-check`), TLS/X.509 인증서(`--cert-dirs`), 시크릿·키 노출(원문 절대 마스킹), 앱 Lockfile 5종(`--scan-path`), 로컬 Docker/Podman 컨테이너 보안 진단(`--check-containers`)
   - 대상 서버의 패키지나 설정을 절대 변경하지 않으며, Non-root 계정 실행 시 권한 부족 항목은 `permission_required`로 안전 분리합니다.

---

### 🖱️ TUI 패널·탭 조작

| 조작 | 동작 |
|------|------|
| `1`~`6` / `Shift+Tab` / `Ctrl+PgUp`·`Ctrl+PgDn` / 탭 바 위 마우스 휠 | 6개 탭 이동 (`[1] Findings` ~ `[6] Compliance`, 양 끝에서 순환) |
| `Tab` | 좌측 목록 ↔ 우측 상세 패널 포커스 전환 (탭마다 기억) |
| `Shift+←→` / `[` `]` | 좌·우 패널 폭 조절 (탭별로 저장, 마지막 입력 후 약 0.7초 뒤 한 번만 저장) |
| 경계선 드래그 | 패널 폭 조절. 마우스를 올리면 경계선이 초록색 굵은 선(`┃`)과 `◀▶` 손잡이로 강조되고, 드래그 중에는 노란색과 `좌 45% │ 우 55%` 라벨이 표시됩니다. |
| 경계선 더블클릭 / `=` | 폭을 기본값(45%)으로 복원 |
| `z` (한글 자판 `ㅋ`) | 포커스된 패널 최대화·복원 (`Esc`로도 복원, 최대화 중 `Tab`으로 좌우 전환) |
| `F4` | 중앙 플랫폼 연동 및 일일 스케줄 관리 모달 (`Ping` 테스트 · `Outbox` 전송 · 스케줄 등록/해제 · `sudo` 명령 복사) |

- 터미널 폭이 **54칸 미만**이면 패널을 하나만 표시하고 `Tab`으로 좌·우를 전환합니다.
- 탭 라벨은 폭에 맞춰 `[4] History & Diff (3)` → `4 History 3` → `4 Hist` → `4`(활성 탭만 이름 표시) 순으로 줄어들어 40칸에서도 여섯 탭이 모두 보입니다.
- 경계선 위 마우스 커서는 `pointer_shape`(`auto`/`off`, [secaudit.conf(5)](man/man5/secaudit.conf.5))에 따라 OSC 22로 좌우 화살표(↔)가 되며, 지원하지 않는 터미널(GNOME Terminal·Terminator 등 VTE 계열, Tabby)에서는 무시되고 위의 경계선 강조만 표시됩니다. tmux·GNU screen·리눅스 콘솔에서는 전송하지 않습니다.
- GNOME Terminal 등 일부 터미널은 `Ctrl+PgUp`/`Ctrl+PgDn`을 터미널 탭 전환에 사용하므로, 이 경우 `Shift+Tab`이나 `1`~`6`, 탭 바 마우스 휠을 사용하세요.
- 상단 헤더 배지, 8종 필터 바(`🔥 KEV` 포함), 5종 정렬(`위험도순` 포함) 및 각 탭별 상세 화면 가이드는 **[`secaudit` Wiki — TUI User Guide](https://github.com/parkjunhong/secaudit/wiki/TUI-User-Guide)**를 참조하세요.

## ⚙️ CLI 옵션 명세 (Long Option 전용)

| 옵션 | 인자 | 설명 |
| :--- | :--- | :--- |
| `--scan` | 없음 | 현재 OS의 미적용 보안 패치를 능동적으로 전수 스캔 |
| `--package` | `<이름...>` | 설치 상태/버전을 검사할 패키지명 (공백·콤마 구분, 반복 가능) |
| `--oss-number` | `<번호...>` | 감사할 OS 권고번호(`USN`/`DSA`/`DLA`/`RHSA`/`RLSA`/`ALSA`/`SUSE`/`ASA`/`HT`) 또는 `CVE` |
| `--show-changelog` | 없음 | 지정 패키지의 전체 체인지로그 출력 (`--package` 필수) |
| `--tui` | 없음 | 감사 결과 또는 `--view` 보고서를 Interactive TUI 워크벤치로 열기 |
| `--view` | `<파일\|ID>` | 저장된 JSON 보고서(로컬 이력 또는 타 서버 수집본) 열람 |
| `--diff` | `<old> <new>` | 두 시점 감사 보고서 간 취약점 변화 비교 |
| `--history` | 없음 | 로컬 저장소 감사 스냅샷 목록 출력 |
| `--format` | `<포맷>` | 출력 포맷: `txt`, `json`, `html`, `md`, `csv`, `sarif`, `cyclonedx`, `spdx`, `prom` (기본값: `txt`) |
| `--output` | `<경로>` | 보고서 파일 저장 (`txt`는 요약 우선 순서 자동 배치) |
| `--save` | 없음 | 점검 결과를 로컬 이력 저장소에 SHA-256 무결성과 함께 저장 |
| `--fail-on` | `<심각도>` | 미조치 취약점 발견 시 종료 코드 `2` 반환 (`critical`\|`high`\|`medium`\|`low`\|`any`) |
| `--offline` | 없음 | 폐쇄망 환경에서 원격 API 차단, 로컬 캐시·체인지로그 전용 검사 |
| `--check-restart` | 없음 | 패치 후 미재시작 프로세스 및 커널 재부팅 필요 여부 점검 포함 |
| `--db-sync` | 없음 | 공식 피드(CISA KEV, FIRST EPSS, 벤더 트래커)로부터 오프라인 DB 동기화 |
| `--db-export` | `<파일>` | 폐쇄망 반입용 오프라인 DB 번들(`.tar.gz` + `.sha256`) 생성 |
| `--db-import` | `<파일>` | 오프라인 DB 번들 SHA-256 검증 및 로컬 원자적 등록 |
| `--db-path` | `<경로>` | 사용자 지정 오프라인 DB 디렉토리 경로 사용 |
| `--policy` | `<경로>` | Policy-as-Code 정책 파일(YAML/JSON) 적용 (위반 시 종료 코드 `2`) |
| `--keygen` | `<경로>` | Ed25519 증적 서명 키쌍 생성 (개인키 `0600` + `.pub`) |
| `--sign` | `<개인키>` | 감사 보고서에 Ed25519 디지털 서명 기록 |
| `--verify-report` | `<파일>` | SHA-256 무결성 및 Ed25519 서명 검증 (`--pubkey` 필수) |
| `--pubkey` | `<공개키>` | `--verify-report` 검증용 공개키 경로 |
| `--bundle-evidence` | `<경로>` | 다중 포맷 + 체인지로그 + `SHA256SUMS` (+ `.sig`) 감사 증적 번들(`.tar.gz`) 생성 |
| `--aggregate` | `<디렉토리>` | 다중 호스트 JSON 감사 보고서 통합 분석 |
| `--profile` | `<프로파일>` | 진단 프로파일 선택: `patch`, `kisa`, `cis`, `container`, `all` (콤마 조합 가능) |
| `--fim-init` | `<경로...>` | FIM-Lite 기준선 해시 스냅샷 생성 |
| `--fim-check` | 없음 | 패키지 무결성(`dpkg`/`rpm`) 및 FIM 기준선 변조 점검 |
| `--cert-dirs` | `<경로...>` | TLS/X.509 인증서 보안 점검 디렉토리 지정 |
| `--secret-dirs` | `<경로...>` | 시크릿/SSH 개인키 노출 점검 디렉토리 지정 (원문 마스킹) |
| `--scan-path` | `<디렉토리>` | 앱 Lockfile(`go.mod`/`npm`/`pip`/`maven`/`cargo`) 의존성 스캔 |
| `--check-containers` | 없음 | 로컬 Docker/Podman 컨테이너 보안 설정 Read-Only 진단 |
| `--inventory` | `<파일>` | Agentless SSH Fleet 다중 호스트 인벤토리(YAML/JSON) 일괄 감사 |
| `--notify-webhook` | `<URL>` | 신규 Critical/KEV/정책 위반 시 중복 억제 Webhook 알림 전송 |
| `--workers` | `<N>` | 병렬 권고 조회 워커 수 (`1`~`16`, 기본값: `4`) |
| `--config` | `<경로>` | 설정 파일(`config.json`) 경로 지정 |
| `--history-dir` | `<경로>` | 로컬 이력 저장 디렉토리 지정 |
| `--daily` | 없음 | 전체 모듈 통합 점검 실행 및 설정된 `rec-api`로 Outbox 스풀 기반 gzip 전송 (`--offline` 시 사내 `rec-api` 전송 지원, `--no-push`로 생략 가능) |
| `--push` / `--push-report` / `--no-push` | 없음 / `<파일\|ID>` / 없음 | 수동 점검 결과 즉시 `rec-api` 전송 / 저장 보고서 사후 전송 / 전송 생략 |
| `--target-id` | `<ID>` | 중앙 플랫폼 연동 대상 ID (`tgt_...`) |
| `--push-url` | `<URL>` | `rec-api` 보고서 수신 URL (`https://.../api/v1/ingest/reports`) |
| `--push-key` / `--push-key-file` | `<KEY>` / `<경로>` | `rec-api` 연동 KEY 또는 `0600` 키 파일 경로 (`SECAUDIT_PUSH_KEY` 환경변수 지원) |
| `--push-ca-cert` | `<경로>` | 사설 CA 인증서 PEM 파일 경로 (HTTPS 검증용) |
| `--tags` | `<태그...>` | 에이전트 식별 메타 태그 (`prod,web`) |
| `--outbox-dir` / `--agent-config` | `<경로>` | 로컬 Outbox 스풀 디렉토리 / 에이전트 설정(`agent.json`) 경로 |
| `--flush-outbox` / `--ping` / `--heartbeat` | 없음 | Outbox 미전송 보고서 재전송 / `rec-api` 연결 테스트 / 생존 Heartbeat 보고 |
| `--setup-schedule` / `--schedule-status` / `--remove-schedule` | 없음 | OS 스케줄러(`systemd` / `cron` / `launchd`) 일일 점검 등록·상태 조회·제거 |
| `--interval` / `--at` / `--random-delay` / `--scheduler` | `<표현식>` / `<HH:MM>` / `<분>` / `<백엔드>` | 실행 주기(`[1-9][0-9]*[m\|h\|d]`, 기본 `1d`) / 기준 시각(기본 `03:00`) / 랜덤 지연(기본 `15`분) / 백엔드(`auto\|systemd\|cron\|launchd`) |
| `--user-schedule` / `--skip-ping` | 없음 | 비루트 사용자 스코프 스케줄 관리 / 등록 시 사전 Ping 테스트 생략 |
| `--verbose` | 없음 | 상세 디버그 로그 출력 (`stderr`) |
| `--version` / `--help` | 없음 | 버전 / 도움말 출력 |

---

## 🚀 사용 예시

```bash
# 1) Interactive TUI 워크벤치 실행 (대화형 터미널)
secaudit

# 2) 시스템 전체 보안 패치 자동 스캔 + 자립형 HTML 보고서 생성 + 이력 저장
secaudit --scan --format html --output ./audit-report.html --save

# 3) 기존 patch-info 호환: 패키지 및 OS 권고번호 정밀 감사
secaudit --package openssl nginx --oss-number USN-6900-1,CVE-2024-5535 --output ./audit.txt

# 4) 폐쇄망 오프라인 모드 감사
secaudit --package sudo --oss-number CVE-2024-5535 --offline

# 5) 타 서버에서 수집한 JSON 보고서를 로컬 TUI로 열람·소견 작성 및 Diff 비교
secaudit --view ./server-a.json --tui
secaudit --diff ./20261201.json ./20261217.json

# 6) CI/CD 파이프라인 심각도 게이트 (High 이상 미조치 시 종료 코드 2)
secaudit --scan --format sarif --output ./secaudit.sarif --fail-on high

# 7) KISA/CIS OS 컴플라이언스 + 미재시작 점검 + Policy-as-Code + Ed25519 증적 번들
sudo secaudit --scan --profile all --check-restart \
  --policy ~/.config/secaudit/policy.yaml \
  --sign ~/.config/secaudit/audit.key \
  --bundle-evidence ./audit-evidence.tar.gz

# 8) 호스트+앱 SBOM 생성 및 Agentless SSH Fleet 일괄 감사
secaudit --scan --scan-path ./my-app --format cyclonedx --output ./sbom.cdx.json
secaudit --inventory ./hosts.yaml --format html --output ./fleet-dashboard.html

# 9) 중앙 플랫폼(rec-api) 연동 및 자동 점검 스케줄 등록/조회/테스트
sudo secaudit --setup-schedule \
  --target-id tgt_01J8K9M2N3P4Q5R6S7T8 \
  --push-url https://sec-api.example.com/api/v1/ingest/reports \
  --push-key sa_live_9a4f8c2e1b7d... \
  --interval 6h \
  --at 03:00
secaudit --schedule-status
secaudit --ping
secaudit --flush-outbox

# 10) 수동 점검 결과 및 기존 저장 보고서 즉시 rec-api 전송
secaudit --scan --profile kisa --push
secaudit --push-report ./audit-report.json
```

---

## 🛠️ 빌드 및 테스트

```bash
make build           # 현재 플랫폼용 정적 바이너리 빌드 (CGO_ENABLED=0)
make check           # go vet + go test -race 전체 검증
make verify-static   # Linux 정적 링크 여부 검증
make bundle          # 4개 플랫폼(linux|darwin x amd64|arm64) 번들 및 SHA256SUMS 생성
make verify-bundle   # 번들 구조·버전·SHA256 무결성 검증
```

## 📚 문서 · Wiki · 이슈 트래커

`STD-DOC-001` 표준에 따라 코드·릴리스 버전과 동기화되는 기술 명세는 [`docs/`](docs/README.md)에, 독립 도구 사용자 가이드·FAQ는 [`secaudit` Wiki](https://github.com/parkjunhong/secaudit/wiki)에, 향후 과제·결함은 [GitHub Issues](https://github.com/parkjunhong/secaudit/issues)에서 관리합니다.

- **[기술 문서 색인 (`docs/`)](docs/README.md)** — 표준 5종 폴더(`architecture/`, `adr/`, `specs/`, `deployment/`, `assets/`) 인덱스
- **[확장 모듈 아키텍처 설계서](docs/architecture/01-extensible-module-architecture.md)** — `AuditModule`, 오프라인 DB, 위험 점수, 정책·서명 기술 설계
- **[KISA / CIS OS 컴플라이언스 카탈로그](docs/specs/01-compliance-catalog-kisa-cis.md)** — 6대 도메인 42개 OS 하드닝 점검 항목 명세
- **[릴리스 및 `sciectl` 연동 규격](docs/deployment/01-release-and-sciectl-integration.md)** — 릴리스 절차 및 `.release` 매니페스트
- **[`secaudit` Wiki](https://github.com/parkjunhong/secaudit/wiki)** — TUI 사용자 가이드, CLI 실전 운영, 폐쇄망 운영, FAQ & Known Limitations
- **[`SECAUDIT Platform` 통합 Wiki (`secaudit-rest-api`)](https://github.com/parkjunhong/secaudit-rest-api/wiki)** — 3-Tier 플랫폼 통합 구축 및 운영 Runbook

---

## 📄 라이선스

Apache License 2.0
