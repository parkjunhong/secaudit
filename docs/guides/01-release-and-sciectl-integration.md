# 🚀 `secaudit` 릴리스 · `sciectl` 연동 · 폐쇄망 운영 가이드

본 문서는 `secaudit`의 신규 버전 릴리스 절차, `parkjunhong/shellscripts`의 `sciectl` 외부 릴리스 매니페스트(`secaudit.release`) 연동 방법, 그리고 폐쇄망(Air-gapped) 서버 반입 운영 절차를 정리합니다.

---

## 1. GitHub Release 표준 발행 절차

`secaudit`은 [.github/workflows/ci.yml](../../.github/workflows/ci.yml)(`main` 브랜치 전용 CI) 및 [.github/workflows/release.yml](../../.github/workflows/release.yml)(`v*` 태그 트리거)로 완전 자동화된 릴리스 파이프라인을 갖추고 있습니다.

### 1.1 릴리스 전 로컬 품질 게이트 검증
```bash
gofmt -l src
grep -rnE '^[[:space:]]*_[[:space:]]*=' src || true
bash -n install/secaudit.completion scripts/install-secaudit.sh
make check
make bundle VERSION=v1.1.0
make verify-bundle VERSION=v1.1.0
make clean
```

### 1.2 브랜치 머지 및 태그 푸시
1. 작업 브랜치(`develop-yyyyMMdd-{랜덤8자}`) → `develop` PR 머지
2. `develop` → `main` PR 생성 → GitHub Actions `CI` 통과 확인 후 머지
3. 최신 `main` 커밋에 annotated 태그 생성 및 푸시:
   ```bash
   git fetch origin
   git tag -a v1.1.0 origin/main -m "Release v1.1.0: <핵심 변경 요약>"
   git push origin v1.1.0
   ```
4. GitHub Actions `Release` 워크플로우가 4개 플랫폼(`linux|darwin` × `amd64|arm64`) 정적 번들(`.tar.gz`), `install-secaudit.sh`, `SHA256SUMS`를 자동 빌드·검증하여 GitHub Release에 발행합니다.

---

## 2. `shellscripts` (`sciectl`) 외부 릴리스 연동 규격

`parkjunhong/shellscripts` 저장소에 `sys/secaudit/secaudit.release` 매니페스트를 등록하면 기존 `dockmon`과 동일한 방식으로 `sciectl install --tool sys/secaudit` 및 `sciectl update`를 지원할 수 있습니다.

### 2.1 `sys/secaudit/secaudit.release` 표준 초안

```ini
# ==============================================================================
# External Release Tool Manifest (sciectl)
# ==============================================================================
TOOL_NAME=secaudit
TITLE=OS 패키지·보안 권고(USN/DSA/RHSA 등) 패치 감사 및 Interactive TUI 보안 점검 도구 (Go)
DESCRIPTION=Linux 및 macOS에서 패키지·권고·CVE 정밀 패치 감사, 능동 스캔, 체인지로그 블록 증적 추출, 이력 Diff 및 6종 보고서 Export를 수행하는 Go 단일 정적 바이너리 Hybrid CLI+TUI 도구
HOMEPAGE=https://github.com/parkjunhong/secaudit
DOCS_URL=https://github.com/parkjunhong/secaudit#readme
DEPENDS=

PROVIDER=github-release
REPO=parkjunhong/secaudit
RELEASE_TAG=latest
INCLUDE_PRERELEASE=false

ASSET_FORMAT=archive
ARCHIVE_TYPE=tar.gz
ASSET_PATTERN={tool}-{os}-{arch}.tar.gz
CHECKSUM_ASSET=SHA256SUMS
CHECKSUM_ALGO=sha256

BINARY_PATH=secaudit
COMPLETION_PATH=secaudit.completion
MAN_DIR=man

VERSION_CMD={bin} --version
VERSION_REGEX=v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)
```

### 2.2 기존 `sys/patch-info` 공존 및 단계적 전환 전략
1. **1단계 (공존기, `v1.0.0` ~ `v1.1.0`)**: `shellscripts/sys/patch-info`는 기존 사용자 호환을 위해 유지하고, `sys/secaudit/secaudit.release`를 병행 제공합니다.
2. **2단계 (기본 전환기, `v1.2.0`+)**: `env/catalogs/default-server.catalog`에 `sys/secaudit`을 기본 도구로 편입하고, `sys/patch-info` README에 `secaudit` 이관 안내를 추가합니다.

---

## 3. 폐쇄망(Air-gapped) 서버 반입 및 정기 점검 운영 예시

### 3.1 바이너리 반입 (인터넷 PC → 폐쇄망 서버)
```bash
# 1) 인터넷 연결 PC에서 릴리스 번들 및 체크섬 다운로드
curl -fsSLO https://github.com/parkjunhong/secaudit/releases/latest/download/secaudit-linux-amd64.tar.gz
curl -fsSLO https://github.com/parkjunhong/secaudit/releases/latest/download/SHA256SUMS

# 2) 폐쇄망 서버 반입 후 무결성 검증 및 압축 해제
grep " secaudit-linux-amd64.tar.gz$" SHA256SUMS | sha256sum -c -
tar -xzf secaudit-linux-amd64.tar.gz -C /tmp/secaudit-pkg
install -m 0755 /tmp/secaudit-pkg/secaudit ~/.local/bin/secaudit
```

### 3.2 정기 무인 점검 (Cron / Ansible 예시)
```bash
# 매일 03:00 오프라인 보안 패치 점검 + 로컬 이력 보관 + High 이상 미조치 감지
0 3 * * * ~/.local/bin/secaudit --scan --offline --save --format json --output /var/tmp/secaudit-$(hostname).json --fail-on high
```
