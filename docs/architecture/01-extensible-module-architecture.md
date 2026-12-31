# 🏗️ `secaudit` 확장 모듈 · 오프라인 DB · 정책 · 서명 아키텍처 설계서

> **문서 구분**: Architecture  
> **기준 버전**: `v2.1.0`  
> **최종 갱신일**: 2026-12-31  
> **원본(SSOT) 저장소**: `secaudit`

> **대상 범위**: `v1.1.0` ~ `v2.1.0` 확장 계층 기술 설계  
> **기준 코드베이스**: `src/internal/{audit,advisory,sysenv,report,history,config,ingest,schedule,app,ui}`

---

## 1. 확장형 플러그인 아키텍처 개요

`v1.0.0`의 [src/internal/audit/model.go](../../src/internal/audit/model.go)에 선반영된 `AuditModule` 인터페이스를 중심으로, 모든 후속 보안 점검 기능은 코어 엔진을 오염시키지 않는 독립 모듈로 결합됩니다.

```mermaid
flowchart TD
    subgraph Entry["Hybrid Presentation"]
        CLI["Headless CLI<br>(--profile / --policy / --db-* / --aggregate)"]
        TUI["Interactive TUI Workbench<br>([1] Findings ~ [6] Compliance / Fleet View)"]
    end

    subgraph Core["Orchestrator & Governance"]
        ORCH["Audit Engine (src/internal/audit)"]
        POL["Policy Engine (src/internal/policy)<br>SLA · KEV Gate · Waiver Expiry"]
        RISK["Risk Scorer (src/internal/risk)<br>CVSS + CISA KEV + EPSS + Runtime"]
        EVID["Evidence Signer (src/internal/evidence)<br>SHA-256 + Ed25519 + Archive"]
    end

    subgraph Modules["Pluggable AuditModules"]
        M1["patch (v1.0 완료)<br>벤더 API · 네이티브 버전 · 체인지로그"]
        M2["runtimecheck (v1.1)<br>미재시작 데몬 · 커널 불일치"]
        M3["compliance (v2.0)<br>KISA · CIS Linux 하드닝"]
        M4["fim / cert / secret (v2.1)<br>패키지 변조 · TLS · 키 권한"]
        M5["sbom / container (v2.2)<br>CycloneDX · SPDX · Docker/Podman"]
    end

    subgraph Data["Intelligence & Persistence"]
        ODB["Air-gapped Offline DB<br>(~/.local/share/secaudit/db/)"]
        HIST["History & Fleet Aggregator"]
    end

    CLI --> ORCH
    TUI --> ORCH
    ORCH --> M1
    ORCH --> M2
    ORCH --> M3
    ORCH --> M4
    ORCH --> M5
    M1 --> ODB
    ORCH --> RISK
    RISK --> ODB
    ORCH --> POL
    ORCH --> EVID
    ORCH --> HIST
```

---

## 2. 핵심 서브시스템 상세 설계

### 2.1 Air-gapped 오프라인 취약점 DB 번들 (`v1.1.0`, `src/internal/offlinedb/`)

폐쇄망 배포 시 외부 DB 서버나 CGO SQLite 없이 `CGO_ENABLED=0` 순수 Go 정적 바이너리 원칙을 유지하기 위해 **압축 인덱스 + 샤딩된 JSON/CBOR 번들 구조**를 채택합니다.

```text
secaudit-db-20261217.tar.zst (또는 .tar.gz)
├── manifest.json          # schema_version, built_at, sources[], sha256_files{}, record_counts
├── kev.json               # CISA Known Exploited Vulnerabilities (CVE -> dateAdded, dueDate, ransomware)
├── epss.json              # CVE -> {epss, percentile} (임계치 이상 또는 전수 압축)
├── ubuntu/
│   ├── noble.json         # source_pkg -> []AdvisoryFix{usn, cves, fixed_ver, severity}
│   └── jammy.json
├── debian/
│   ├── bookworm.json
│   └── bullseye.json
├── rhel/
│   └── rhel9.json         # CSAF VEX 정규화 인덱스
├── alpine/
│   └── v3.20.json
└── arch/
    └── avg.json
```

- **성능 목표**: 호스트 배포판 파일 1개 + `kev.json` + `epss.json`만 메모리에 로드하므로, 전체 패키지 2,000개 대상 전수 매칭을 **500ms 이내**에 완료합니다.
- **무결성 검증**: `--db-import` 실행 시 `manifest.json`의 파일별 SHA-256과 번들 전체 체크섬을 검증하며, 실패 시 기존 DB를 원자적으로 보존(롤백)합니다.

---

### 2.2 실효 위험 점수(Effective Risk Score) 산출 공식 (`v1.1.0`, `src/internal/risk/`)

단순 CVSS 점수가 실제 패치 우선순위를 왜곡하는 문제를 해결하기 위해 아래 가중 모델을 적용합니다.

$$\text{EffectiveScore} = \min\Big(100,\; \text{CVSS}\times 6.0 + \text{KEVBonus} + \text{EPSS}\times 25.0 + \text{RuntimeBonus}\Big)$$

| 구성 요소 | 점수 범위 | 산출 기준 |
| :--- | :---: | :--- |
| **Base CVSS v3** | `0 ~ 60` | `CVSS * 6.0` (CVSS 미제공 시 심각도 기본값: Critical=9.5, High=7.8, Medium=5.5, Low=3.0) |
| **CISA KEV Bonus** | `0` 또는 `+30` | CISA KEV 카탈로그 등재 시 즉시 `+30` 및 `P0` 승격 |
| **EPSS Score** | `0 ~ 25` | 30일 내 악용 확률(`0.0 ~ 1.0`) × `25.0` |
| **Runtime Exposure Bonus** | `0 ~ 15` | 해당 패키지 라이브러리/바이너리가 현재 실행 중 프로세스(`/proc/*/maps`)에 적재되었거나 외부 리스닝 포트에 바인딩된 경우 `+15` |

---

### 2.3 패치 후 미재시작 프로세스·커널 탐지 (`v1.1.0`, `src/internal/runtimecheck/`)

1. **커널 재부팅 필요 여부**:
   - 실행 커널: `uname -r` (예: `6.8.0-49-generic`)
   - 설치 최신 커널:
     - Debian/Ubuntu: 설치된 `linux-image-[0-9]*` 중 `version.CompareDeb` 기준 최고 버전 추출
     - RHEL/Rocky: `rpm -q --last kernel-core` 최상단 버전과 `uname -r` 비교
   - 불일치 시 `Finding{Module: "runtime", Advisory: "RUNTIME-KERNEL-REBOOT", Status: StatusActionRequired}` 생성.
2. **삭제된 공유 라이브러리 점유 프로세스 탐지**:
   - `/proc/<pid>/maps`에서 ` (deleted)`로 끝나고 `.so` 또는 `/usr/bin`/`/usr/sbin` 경로에 속하는 매핑을 스캔.
   - `/proc/<pid>/comm` 및 `/proc/<pid>/cgroup`에서 systemd 유닛명(`nginx.service`, `sshd.service` 등)을 추출하여 안전한 재시작 가이드(`sudo systemctl restart <unit>`)를 생성.

---

### 2.4 Policy-as-Code 스키마 (`v1.2.0`, `src/internal/policy/`)

```yaml
schema_version: 1
environment: prod

fail_gates:
  kev_open: true                  # CISA KEV 등재 미조치 1건 이상 시 즉시 종료 코드 2
  max_age_days:
    critical: 7                   # 최초 탐지(이력 기준) 후 7일 초과 미조치 시 실패
    high: 30
  min_compliance_score: 80        # v2.0 컴플라이언스 종합 점수 80점 미만 시 실패
  require_reboot_check: false

waivers:
  - id: "CVE-2024-5535"
    package: "openssl"
    reason: "내부 격리망 전용, 방화벽 ACL로 외부 접근 차단"
    ticket: "SEC-2026-412"
    approver: "security-lead"
    expires_at: "2027-01-31"      # 만료 시 자동 해제 및 실패 평가 대상 복귀
```

---

### 2.5 암호학적 증적 서명 (`v1.2.0`, `src/internal/evidence/`)

- **서명 대상**: `AuditReport`의 `Integrity.SHA256` 다이제스트 및 핵심 메타데이터(`report_id`, `scanned_at`, `hostname`)를 정규화한 페이로드.
- **알고리즘**: 순수 Go 표준 라이브러리 `crypto/ed25519` (외부 OpenSSL/GPG 의존성 없음, `CGO_ENABLED=0` 유지).
- **저장 형태**: 보고서 내부 `integrity.signature` (Base64) + 선택적 분리 서명 파일(`report.json.sig`).
- **검증 플로우**:
  1. `VerifyIntegrity()`로 JSON 본문과 `integrity.sha256` 일치 여부 검증
  2. 지정 공개키(`--pubkey`)로 Ed25519 서명 검증
  3. 두 검증이 모두 통과할 때만 `VERIFIED (OK)` 반환 (종료 코드 `0`).

---

### 2.6 확장 `AuditModule` 인터페이스 규격 (`v2.0.0+`)

현재 `src/internal/audit/model.go`에 정의된 `AuditModule` 인터페이스를 하위 호환 유지하면서 프로파일 메타데이터와 점수 계산을 지원하도록 확장합니다.

```go
type ModuleMeta struct {
    Name        string   // "patch", "runtime", "kisa", "cis", "fim", "cert", "secret", "container"
    Version     string
    Profiles    []string // 이 모듈이 속한 프로파일 태그
    RequiresRoot bool
}

type ModuleResult struct {
    Findings           []Finding
    PermissionSkipped  int     // Non-root 실행으로 건너뛴 항목 수
    DomainScores       map[string]float64
}
```
