#!/usr/bin/env bash
# =======================================
# @author : parkjunhong77@gmail.com
# @title : install-secaudit.sh: secaudit GitHub Release 단독 설치 스크립트
# @license : Apache License 2.0
# @since : 2026-12-17
# @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
# =======================================
readonly RELEASE_VERSION="dev"
readonly GITHUB_REPO="parkjunhong/secaudit"

set -euo pipefail

TARGET_MODE="local"
INSTALL_VERSION="${RELEASE_VERSION}"
BIN_DIR=""
COMP_DIR=""
MAN_DIR=""

print_help() {
  cat <<'EOF'
사용법: install-secaudit.sh [옵션]

GitHub Releases에서 현재 OS/아키텍처용 secaudit 정적 번들을 다운로드하고
SHA-256 무결성 검증 후 바이너리, Bash 자동완성 및 man 페이지를 설치합니다.

옵션 (Long Option 전용):
  --target <local|global>  설치 범위 지정 (기본값: local -> ~/.local)
  --version <tag>          설치할 릴리스 태그 지정 (예: v1.0.0, 기본값: latest)
  --help                   도움말 출력
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help)
      print_help
      exit 0
      ;;
    --target)
      if [[ $# -lt 2 ]]; then
        printf "[ERROR] --target 값이 필요합니다.\n" >&2
        exit 1
      fi
      TARGET_MODE="$2"
      shift 2
      ;;
    --target=*)
      TARGET_MODE="${1#*=}"
      shift
      ;;
    --version)
      if [[ $# -lt 2 ]]; then
        printf "[ERROR] --version 값이 필요합니다.\n" >&2
        exit 1
      fi
      INSTALL_VERSION="$2"
      shift 2
      ;;
    --version=*)
      INSTALL_VERSION="${1#*=}"
      shift
      ;;
    *)
      printf "[ERROR] 알 수 없는 옵션입니다: %s\n" "$1" >&2
      exit 1
      ;;
  esac
done

case "${TARGET_MODE}" in
  local)
    BIN_DIR="${HOME}/.local/bin"
    COMP_DIR="${HOME}/.local/share/bash-completion/completions"
    MAN_DIR="${HOME}/.local/share/man"
    ;;
  global)
    BIN_DIR="/usr/local/bin"
    COMP_DIR="/usr/share/bash-completion/completions"
    MAN_DIR="/usr/local/share/man"
    ;;
  *)
    printf "[ERROR] --target 값은 local 또는 global 이어야 합니다: %s\n" "${TARGET_MODE}" >&2
    exit 1
    ;;
esac

detect_os() {
  case "$(uname -s)" in
    Linux) echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)
      printf "[ERROR] 지원되지 않는 OS입니다: %s\n" "$(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      printf "[ERROR] 지원되지 않는 아키텍처입니다: %s\n" "$(uname -m)" >&2
      exit 1
      ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
ASSET="secaudit-${OS}-${ARCH}.tar.gz"

if [[ "${INSTALL_VERSION}" == "dev" || "${INSTALL_VERSION}" == "latest" ]]; then
  BASE_URL="https://github.com/${GITHUB_REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${INSTALL_VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

printf "[INFO] 다운로드 중: %s/%s\n" "${BASE_URL}" "${ASSET}"
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

printf "[INFO] SHA-256 무결성 검증 중...\n"
(
  cd "${TMP_DIR}"
  grep " ${ASSET}\$" SHA256SUMS > SHA256SUMS.target
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS.target
  else
    shasum -a 256 -c SHA256SUMS.target
  fi
)

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}/extract"

mkdir -p "${BIN_DIR}" "${COMP_DIR}" "${MAN_DIR}/man1" "${MAN_DIR}/man5"
install -m 0755 "${TMP_DIR}/extract/secaudit" "${BIN_DIR}/secaudit"
install -m 0644 "${TMP_DIR}/extract/secaudit.completion" "${COMP_DIR}/secaudit"
install -m 0644 "${TMP_DIR}/extract/man/man1/secaudit.1" "${MAN_DIR}/man1/secaudit.1"
install -m 0644 "${TMP_DIR}/extract/man/man5/secaudit.conf.5" "${MAN_DIR}/man5/secaudit.conf.5"

printf "[INFO] secaudit 설치 완료: %s/secaudit\n" "${BIN_DIR}"
"${BIN_DIR}/secaudit" --version || true
