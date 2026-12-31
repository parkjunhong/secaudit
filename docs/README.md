# 📚 `secaudit` 기술 문서 색인 (`docs/`)

> **문서 구분**: Index  
> **기준 버전**: `v2.1.0`  
> **최종 갱신일**: 2026-12-31  
> **원본(SSOT) 저장소**: `secaudit`  
> **도구 Wiki (`secaudit`)**: https://github.com/parkjunhong/secaudit/wiki  
> **플랫폼 통합 Wiki (`SECAUDIT Platform`)**: https://github.com/parkjunhong/secaudit-rest-api/wiki

본 디렉토리는 `STD-DOC-001` 표준 5종 폴더 규격에 따라 **`secaudit` 코드·릴리스 버전과 원자적으로 동기화되는 기술 명세(Docs-as-Code)**를 관리합니다.

---

## 🗂️ 표준 5종 문서 디렉토리 구조

| 디렉토리 | 용도 | 주요 문서 |
| :--- | :--- | :--- |
| [architecture/](./architecture/) | 모듈 내부 아키텍처, 데이터 모델, 확장 인터페이스 | [01-extensible-module-architecture.md](./architecture/01-extensible-module-architecture.md) |
| [adr/](./adr/) | 아키텍처 의사결정 기록 (불변 이력) | [0000-template.md](./adr/0000-template.md) |
| [specs/](./specs/) | 코드 1:1 매핑 상세 규격·점검 카탈로그 | [01-compliance-catalog-kisa-cis.md](./specs/01-compliance-catalog-kisa-cis.md) |
| [deployment/](./deployment/) | 표준 빌드·패키징·릴리스·`sciectl` 연동 레퍼런스 | [01-release-and-sciectl-integration.md](./deployment/01-release-and-sciectl-integration.md) |
| [assets/](./assets/) | `README.md` 및 기술 문서용 경량 다이어그램·SVG | `tui-findings-overview.png`, `tui-tab-*.svg` |

---

## 🔗 Wiki 및 Issue Tracker 경계

- **독립 도구 `secaudit` 사용자 가이드 · 폐쇄망 단독 운영 · FAQ · 아카이브**: [`secaudit` Wiki](https://github.com/parkjunhong/secaudit/wiki)
- **`SECAUDIT Platform` 3-Tier 통합 구축 · 인프라 맵 · 서버 운영 Runbook**: [`secaudit-rest-api` Wiki](https://github.com/parkjunhong/secaudit-rest-api/wiki)
- **향후 개발 과제 · 버그 · 기술 부채 · 알려진 제약사항**: [GitHub Issues](https://github.com/parkjunhong/secaudit/issues) (`type:*`, `prio:*`, `status:*`, `area:*` 4축 소문자 라벨)

---

## 📌 문서 작성 및 거버넌스 원칙 (`STD-DOC-001`)

1. **코드-문서 원자적 동기화**: CLI 옵션, 설정 스키마, 컴플라이언스 규칙, 빌드·배포 스크립트 변경 시 동일 PR에서 연관 `docs/`와 `man/`을 함께 갱신합니다.
2. **민감정보 및 실운영 정보 커밋 금지**: 실제 사내 IP(`10.x.x.x`, `192.168.x.x`, `172.16-31.x.x`), 내부 도메인, 시크릿은 Git에 커밋하지 않고 가상 예시(`example.com`, `198.51.100.x`, `<YOUR_AGENT_KEY>`)만 허용합니다.
3. **Read-Only 절대 원칙 & Zero-Dependency 정적 바이너리**: 모든 기능은 대상 시스템을 변경하지 않는 읽기 전용 동작과 `CGO_ENABLED=0` 크로스 플랫폼 정적 빌드를 유지합니다.
