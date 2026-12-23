# ⚙️ `secaudit` CLI 실전 운영 가이드 (Phase 2A ~ Phase 5 / `v3.0.0`)

> 본 가이드는 `secaudit v3.0.0`의 모든 확장 CLI 기능(폐쇄망 오프라인 DB, 미재시작 탐지, Policy-as-Code, Ed25519 증적 서명, 다중 호스트 통합, KISA/CIS 컴플라이언스, FIM/TLS/시크릿/SBOM/컨테이너, SSH Fleet, Prometheus/Webhook)의 실전 사용 예시와 설정 파일 샘플을 제공합니다.

---

## 1. 폐쇄망(Air-gapped) 오프라인 취약점 DB & 미재시작 탐지 (`v1.1.0`)

### 1.1 인터넷 연결 PC에서 DB 동기화 및 번들 반출
```bash
# 1) 공식 피드(CISA KEV, FIRST EPSS, Debian/Arch 트래커) 동기화
secaudit --db-sync

# 2) 폐쇄망 반입용 번들(.tar.gz + .sha256) 생성
secaudit --db-export ./secaudit-db-20261223.tar.gz
```

### 1.2 폐쇄망 서버 반입 및 오프라인 전수 감사 + 미재시작 점검
```bash
# 1) SHA-256 무결성 검증 및 원자적 DB 등록 (변조 시 기존 DB 자동 보존)
secaudit --db-import ./secaudit-db-20261223.tar.gz

# 2) 완전 오프라인 전수 스캔 + 커널 재부팅/미재시작 프로세스 탐지
secaudit --scan --offline --check-restart --format html --output ./airgap-report.html --save
```

---

## 2. Policy-as-Code · Ed25519 증적 서명 · 다중 호스트 통합 (`v1.2.0`)

### 2.1 `policy.yaml` 정책 파일 샘플 (`~/.config/secaudit/policy.yaml`)
```yaml
schema_version: 1
environment: prod

fail_gates:
  kev_open: true                  # CISA KEV 미조치 1건 이상 시 종료 코드 2
  max_age_days:
    critical: 7                   # Critical 7일 초과 미조치 시 실패
    high: 30
  min_compliance_score: 80        # KISA/CIS 컴플라이언스 80점 미만 시 실패
  require_reboot_check: false     # 커널 재부팅 필요 시 실패 여부

waivers:
  - id: "CVE-2024-5535"
    package: "openssl"
    reason: "내부 격리망 전용, 방화벽 ACL로 외부 접근 차단"
    ticket: "SEC-2026-412"
    approver: "security-lead"
    expires_at: "2027-01-31"      # 만료 7일 전 경고, 만료 시 action_required 자동 복원
```

```bash
# 정책 적용 실행 (위반 시 종료 코드 2 반환)
secaudit --scan --profile all --policy ./policy.yaml --format json --output ./report.json
```

### 2.2 Ed25519 키쌍 생성 · 보고서 서명 · 검증 · 통합 증적 번들
```bash
# 1) Ed25519 키쌍 생성 (개인키 0600, 공개키 .pub 0644)
secaudit --keygen ~/.config/secaudit/audit.key

# 2) 보고서 생성 + 서명 + 제출용 통합 감사 증적 아카이브(.tar.gz) 생성
secaudit --scan --sign ~/.config/secaudit/audit.key \
  --format json --output ./report.json \
  --bundle-evidence ./audit-evidence-20261223.tar.gz

# 3) 제3자/감사기관 위변조 및 서명 검증 (1바이트 변조 시 종료 코드 1)
secaudit --verify-report ./report.json --pubkey ~/.config/secaudit/audit.key.pub
```

### 2.3 다중 호스트 JSON 통합 분석 (`--aggregate`)
```bash
# 수집된 수십~수백 대 서버 *.json 디렉토리를 단일 HTML 대시보드 및 CSV로 통합
secaudit --aggregate ./collected-reports/ --format html --output ./fleet-dashboard.html
secaudit --aggregate ./collected-reports/ --format csv  --output ./fleet-summary.csv
```

---

## 3. KISA · CIS OS 보안 컴플라이언스 진단 (`v2.0.0`)

```bash
# KISA 주요정보통신기반시설 기준 진단 + TUI [6] Compliance 탭으로 열람
sudo secaudit --profile kisa --tui

# CIS Benchmark 기준 진단 + Markdown 보고서 저장
sudo secaudit --profile cis --format md --output ./cis-report.md

# 패치 + KISA + CIS 종합 진단 (Non-root 실행 시 권한 부족 항목은 permission_required로 안전 분리)
secaudit --scan --profile all --format html --output ./full-posture.html
```

---

## 4. FIM-Lite · TLS 인증서 · 시크릿 · SBOM · Lockfile · 컨테이너 (`v2.1.0` ~ `v2.2.0`)

```bash
# 1) FIM-Lite: 기준선 생성 후 변조·신규·삭제 및 dpkg/rpm 패키지 무결성 검증
secaudit --fim-init /etc/ssh /usr/local/bin
secaudit --fim-check --format txt

# 2) TLS 인증서 만료/약한 키/SHA-1 점검 + 시크릿·SSH 키 노출 점검 (원문 절대 마스킹)
secaudit --cert-dirs /etc/letsencrypt/live /etc/nginx/ssl \
         --secret-dirs ~/.ssh /opt/app/config

# 3) 호스트 OS + 앱 Lockfile 의존성 SBOM 생성 (CycloneDX 1.5 / SPDX 2.3)
secaudit --scan --scan-path /opt/my-service --format cyclonedx --output ./sbom.cdx.json
secaudit --scan --scan-path /opt/my-service --format spdx      --output ./sbom.spdx.json

# 4) 로컬 Docker / Podman 컨테이너 보안 설정 Read-Only 진단
secaudit --check-containers
```

---

## 5. Agentless SSH Fleet · Prometheus · Webhook 연동 (`v3.0.0`)

### 5.1 `hosts.yaml` 인벤토리 샘플
```yaml
workers: 4
timeout_seconds: 60
hosts:
  - name: web-01
    address: 10.0.1.10
    user: auditor
    port: 22
    remote_bin: secaudit
  - name: db-01
    address: 10.0.1.20
    user: auditor
```

```bash
# Agentless SSH Fleet 일괄 감사 (기존 ~/.ssh/config 및 SSH Agent 자동 재사용)
secaudit --inventory ./hosts.yaml --check-restart --format html --output ./fleet.html
```

### 5.2 Prometheus Textfile Exporter & 중복 억제 Webhook
```bash
# Node Exporter textfile_collector용 .prom 메트릭 출력
secaudit --scan --check-restart --profile kisa \
  --format prom --output /var/lib/node_exporter/textfile_collector/secaudit.prom

# 신규 Critical/KEV 또는 정책 위반 시에만 Slack/Mattermost/Teams Webhook 발송 (동일 상태 중복 억제)
secaudit --scan --policy ~/.config/secaudit/policy.yaml \
  --notify-webhook https://hooks.example.com/services/XXX/YYY/ZZZ
```

---

## 6. 표준 종료 코드 (Exit Codes)

| 종료 코드 | 의미 |
| :---: | :--- |
| **`0`** | 정상 완료 (정책 및 `--fail-on` 기준 통과) |
| **`1`** | 인자 오류, 실행/입출력 오류, 서명/무결성 검증 실패 (`--verify-report`) |
| **`2`** | `--fail-on` 임계치 이상 미조치 취약점 발견 또는 `--policy` 보안 게이트 위반 |
