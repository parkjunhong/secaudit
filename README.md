# 🛡️ secaudit (Security Audit)

> **OS 패키지 · 보안 권고(USN/DSA/DLA/RHSA/RLSA/ALSA/SUSE/ASA/CVE) 정밀 패치 감사 · 능동 스캔 · 증적 관리 Hybrid CLI + Interactive TUI 도구 (Go)**

`secaudit`은 기존 Python 기반 `patch-info`의 실전 감사 엔진(**벤더 권고 버전 비교 + 블록 단위 체인지로그 증적 추출 + Read-Only 절대 안전성**)을 Go 단일 정적 바이너리(`CGO_ENABLED=0`)로 전환하고, **능동적 전체 시스템 스캔, 5탭 Interactive TUI 워크벤치, SHA-256 무결성 이력/Diff, 6종 다중 포맷 보고서 Export**를 통합한 보안 점검 도구입니다.

---

## ✨ 주요 특징

1. **Hybrid CLI + Interactive TUI 아키텍처**
   - **Headless CLI**: Cron, Ansible, CI/CD(`--fail-on`), SSH 일괄 수집을 위한 무인 배치 모드와 기존 `patch-info` Long Option 100% 하위 호환.
   - **Interactive TUI 워크벤치 (`tcell/v2`)**: 5개 탭(`[1] Findings`, `[2] Packages`, `[3] New Audit`, `[4] History & Diff`, `[5] Export`), 좌우 Split-Pane 상세, 체인지로그 CVE 하이라이트, 감사자 소견/예외(Waiver) 편집, 4종 TrueColor 테마, 한글 2벌식 자모 단축키, 마우스 클릭/휠, 로컬+OSC52 클립보드 복사.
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
4. **감사 증적 · 무결성 · 시점 간 Diff · 6종 Export**
   - 표준 `AuditReport v1` JSON 스키마 + 본문 위변조 검증용 **SHA-256 무결성 해시**
   - 파일 기반 로컬 이력 저장소 (`~/.local/share/secaudit/history/`) 및 시점 간 비교(`+신규`, `-해결`, `=미조치지속 N일`)
   - **6종 Export**: `TXT` (요약 우선 순서 호환), `JSON`, 단일 자립형 `HTML` 대시보드, `Markdown`, Excel 호환 `CSV`(UTF-8 BOM), `SARIF 2.1.0`
5. **Read-Only 절대 안전성 및 폐쇄망(`--offline`) 지원**
   - 대상 서버의 패키지나 설정을 절대 변경하지 않으며, 일반(Non-root) 계정에서도 정상 동작합니다.

---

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
| `--format` | `<포맷>` | 출력 포맷: `txt`, `json`, `html`, `md`, `csv`, `sarif` (기본값: `txt`) |
| `--output` | `<경로>` | 보고서 파일 저장 (`txt`는 요약 우선 순서 자동 배치) |
| `--save` | 없음 | 점검 결과를 로컬 이력 저장소에 SHA-256 무결성과 함께 저장 |
| `--fail-on` | `<심각도>` | 미조치 취약점 발견 시 종료 코드 `2` 반환 (`critical`\|`high`\|`medium`\|`low`\|`any`) |
| `--offline` | 없음 | 폐쇄망 환경에서 원격 API 차단, 로컬 캐시·체인지로그 전용 검사 |
| `--workers` | `<N>` | 병렬 권고 조회 워커 수 (`1`~`16`, 기본값: `4`) |
| `--config` | `<경로>` | 설정 파일(`config.json`) 경로 지정 |
| `--history-dir` | `<경로>` | 로컬 이력 저장 디렉토리 지정 |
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

## 📚 로드맵 및 설계 문서

향후 `secaudit`의 보안 기능 강화 방향(`v1.1.0` ~ `v3.0.0`)과 아키텍처 상세 설계는 [`docs/`](docs/README.md) 디렉토리에서 관리합니다.

- **[문서 허브](docs/README.md)** — 전체 문서 인덱스 및 버전별 진화 요약
- **[보안 강화 로드맵 및 개발계획서](docs/roadmap/01-security-enhancement-roadmap.md)** — Air-gapped 오프라인 DB, KEV/EPSS, 미재시작 프로세스 탐지, Policy-as-Code, Ed25519 서명, KISA/CIS 컴플라이언스, FIM/인증서/SBOM, Agentless Fleet 단계별 계획
- **[KISA / CIS OS 컴플라이언스 카탈로그](docs/roadmap/02-compliance-catalog-kisa-cis.md)** — 6대 도메인 42개 OS 하드닝 점검 항목 명세
- **[확장 모듈 아키텍처 설계서](docs/architecture/01-extensible-module-architecture.md)** — `AuditModule`, 오프라인 DB, 위험 점수, 정책·서명 기술 설계
- **[릴리스 및 `sciectl` 연동 가이드](docs/guides/01-release-and-sciectl-integration.md)** — 릴리스 절차, `.release` 매니페스트 및 폐쇄망 운영

---

## 📄 라이선스

Apache License 2.0
