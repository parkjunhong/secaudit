# 📚 `secaudit` 문서 허브 (Documentation Hub)

본 디렉토리는 **`secaudit` (Security Audit)** 프로젝트의 공식 아키텍처 설계서, 중장기 보안 강화 개발계획서(Roadmap), OS 컴플라이언스 점검 항목 카탈로그 및 릴리스·배포 운영 가이드를 관리합니다.

> [!IMPORTANT]
> 향후 `secaudit`의 모든 기능 개선·보안 모듈 확장·CLI/TUI 스펙 변경은 본 디렉토리의 **마스터 개발계획서([01-security-enhancement-roadmap.md](roadmap/01-security-enhancement-roadmap.md))**를 기준 문서(Single Source of Truth)로 삼아 단계적으로 추진합니다.

---

## 🗂️ 문서 목차

| 분류 | 문서 | 설명 |
| :--- | :--- | :--- |
| **로드맵 · 개발계획** | [01-security-enhancement-roadmap.md](roadmap/01-security-enhancement-roadmap.md) | **[마스터 개발계획서]** `v1.1.0` ~ `v3.0.0` 보안 강화 기능 청사진, 단계별 WBS, CLI/TUI 확장 명세, 우선순위 및 완료 기준(DoD) |
| **컴플라이언스 명세** | [02-compliance-catalog-kisa-cis.md](roadmap/02-compliance-catalog-kisa-cis.md) | `v2.0.0` OS 하드닝·컴플라이언스 점검 항목 카탈로그 (KISA 주요정보통신기반시설 Linux & CIS Benchmark 매핑, Non-root 저하 정책) |
| **기술 아키텍처** | [01-extensible-module-architecture.md](architecture/01-extensible-module-architecture.md) | `AuditModule` 플러그인 구조, Air-gapped 오프라인 DB 번들, KEV/EPSS 위험 점수, Policy-as-Code, Ed25519 증적 서명 설계서 |
| **운영 · 배포 가이드** | [01-release-and-sciectl-integration.md](guides/01-release-and-sciectl-integration.md) | GitHub Release 태그 발행 절차, `shellscripts` 내 `sciectl` `.release` 연동 및 폐쇄망 반입·운영 가이드 |
| **TUI 사용자 가이드** | [02-tui-user-guide.md](guides/02-tui-user-guide.md) | Interactive TUI 상단 헤더 배지, 6개 탭별 상세 사용법 및 스크린샷, 8종 필터, 5종 정렬, 전체 단축키(한글 자모 포함) |
| **CLI 실전 운영 가이드** | [03-cli-enterprise-guide.md](guides/03-cli-enterprise-guide.md) | 폐쇄망 오프라인 DB, `policy.yaml`, Ed25519 서명·증적 번들, KISA/CIS, FIM/TLS/시크릿/SBOM/컨테이너, SSH Fleet, Prometheus/Webhook |

---

## 🗺️ 버전별 진화 요약

| 버전 | 단계 | 핵심 테마 | 상태 |
| :---: | :--- | :--- | :---: |
| **`v1.0.0`** | **Phase 1 (Foundation)** | Go 단일 바이너리 전환, OS 패치·권고·CVE 정밀 감사, 네이티브 버전 비교기, 체인지로그 블록 증적, 능동 스캔, 6종 Export, 5탭 Interactive TUI | **✅ 완료** |
| **`v1.1.0`** | **Phase 2A (Air-gap & Risk)** | 폐쇄망 오프라인 취약점 DB 번들(`.tar.gz`), **CISA KEV + EPSS** 위험 우선순위화, **패치 후 미재시작 서비스·커널 탐지** | **✅ 완료** |
| **`v1.2.0`** | **Phase 2B (Governance & Fleet)** | **Policy-as-Code (`policy.yaml`)**, **Ed25519 디지털 서명** 및 감사 패키지 번들, **다중 호스트 JSON 통합 뷰 (`--aggregate`)** | **✅ 완료** |
| **`v2.0.0`** | **Phase 3 (OS Compliance)** | `AuditModule` 기반 **KISA 주요정보통신기반시설(Linux) / CIS Benchmark** OS 설정 하드닝 진단 및 보안 점수(0~100) | **✅ 완료** |
| **`v2.1.0` ~ `v2.2.0`** | **Phase 4 (Runtime & Supply Chain)** | **FIM-Lite**(`dpkg --verify`/`rpm -Va`), **TLS/X.509 인증서**, **시크릿 권한 노출**(마스킹), **SBOM(CycloneDX/SPDX)** 및 컨테이너 보안 진단 | **✅ 완료** |
| **`v3.0.0`** | **Phase 5 (Enterprise Fleet)** | **Agentless SSH 멀티호스트 오케스트레이션**, Prometheus Textfile Exporter, Webhook/알림 연동 | **✅ 완료** |

---

## 📌 문서 작성 및 변경 원칙

1. **설계 우선(Design-First)**: 새로운 보안 점검 모듈이나 CLI 옵션을 구현하기 전에 해당 문서를 먼저 갱신하여 스키마 하위 호환성과 Read-Only 안전 원칙을 검증합니다.
2. **Read-Only 절대 원칙 수호**: 모든 신규 기능은 대상 운영 서버의 패키지·설정·프로세스를 변경하지 않는 **읽기 전용(Read-Only)** 동작을 기본 불변식으로 유지합니다.
3. **Zero-Dependency 정적 바이너리 원칙**: 모든 단계에서 `CGO_ENABLED=0` 순수 Go 정적 빌드(`linux|darwin` × `amd64|arm64`) 호환성을 유지합니다.
