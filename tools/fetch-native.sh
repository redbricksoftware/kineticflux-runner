#!/usr/bin/env bash
set -euo pipefail

# Fetch pinned native binaries into gitignored `vendor/`.
# Usage: ./tools/fetch-native.sh [mac-arm64|linux-x64|linux-arm64|all]
# Nothing is installed into the system; every archive is verified by SHA-256.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="${ROOT_DIR}/vendor"

PDFIUM_TAG="chromium/8179"
PDFIUM_BASE_URL="https://github.com/bblanchon/pdfium-binaries/releases/download/${PDFIUM_TAG}"

# Exact libvips version used by Node's sharp (@img/sharp-libvips-*@1.3.5, NO Homebrew).
LIBVIPS_VERSION="1.3.5"
LIBVIPS_NPM_BASE="https://registry.npmjs.org/@img"

sha256_file() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print $1}'
  else
    shasum -a 256 "$f" | awk '{print $1}'
  fi
}

sha512_sri_file() {
  local f="$1"
  printf 'sha512-%s' "$(openssl dgst -sha512 -binary "$f" | base64 | tr -d '\n')"
}

detect_platform() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}-${arch}" in
    Darwin-arm64) echo "mac-arm64" ;;
    Linux-x86_64) echo "linux-x64" ;;
    Linux-aarch64|Linux-arm64) echo "linux-arm64" ;;
    *)
      echo "Unsupported host platform: ${os}-${arch}" >&2
      exit 1
      ;;
  esac
}

pdfium_sha256() {
  case "$1" in
    mac-arm64)   echo "44b7c6f55dd33454d0909728bd0adf6c86a8e141b36f07a6b6f50e228e1dfb46" ;;
    linux-x64)   echo "b4766a6bf2856efbcc6c3cc7d6ae9022bdc6bb36ddc1acdd92d1f1873f773f4b" ;;
    linux-arm64) echo "18bb6d568257b28d14f6c3b8bfb48caf73d4615b319ca4d43b424c2a03431d9f" ;;
    *)
      echo "Unknown PDFium platform: $1" >&2
      exit 1
      ;;
  esac
}

libvips_pkg_name() {
  case "$1" in
    dev)         echo "sharp-libvips-dev" ;;
    mac-arm64)   echo "sharp-libvips-darwin-arm64" ;;
    linux-x64)   echo "sharp-libvips-linux-x64" ;;
    linux-arm64) echo "sharp-libvips-linux-arm64" ;;
    *)
      echo "Unknown libvips target: $1" >&2
      exit 1
      ;;
  esac
}

libvips_sri() {
  case "$1" in
    dev)         echo "sha512-kbf/9MnJlYbY3PcDZ71oLaLW3oBf+1wJqE2nRyrqywbIRGMIgXEW3DOV9vTQc+WiF2zwuDICUMv8QSAhLhANdw==" ;;
    mac-arm64)   echo "sha512-MJiGpG6czDeMzK6UdnrrCLYJEouGtLtsqiZZK8MOk0i+GPuKQ+lcpt7Hdi28h5Q0PLGpgTSm1AdWtAxSn6CD+A==" ;;
    linux-x64)   echo "sha512-3VGDsRGFGVidz6AIeLWYxNlo6yZizVkEr0O3dgex6rsNHtCm6jgIj6bseSfOamn8Nq/Hcw6JZ9TxTT5ASjy+Sg==" ;;
    linux-arm64) echo "sha512-uobFASVW42cKPBb+Vzk/ISzq9POzJ2BurZFvZqamTctzBxcAHc8mOBg3m+kxywHoDaOFziZeTg6uCcMv3s3vkA==" ;;
    *)
      echo "Unknown libvips target: $1" >&2
      exit 1
      ;;
  esac
}

fetch_pdfium() {
  local platform="$1"
  local expected_sha
  expected_sha="$(pdfium_sha256 "${platform}")"
  local asset="pdfium-${platform}.tgz"
  local dest="${VENDOR_DIR}/pdfium/${platform}"
  local stamp="${dest}/.version"

  if [[ -f "${stamp}" && "$(cat "${stamp}")" == "${PDFIUM_TAG}" ]]; then
    echo "pdfium ${platform} (${PDFIUM_TAG}) already present at ${dest}"
    return 0
  fi

  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' RETURN

  echo "Downloading ${asset} (${PDFIUM_TAG})..."
  curl -fsSL -o "${tmp}/${asset}" "${PDFIUM_BASE_URL}/${asset}"

  local actual_sha
  actual_sha="$(sha256_file "${tmp}/${asset}")"
  if [[ "${actual_sha}" != "${expected_sha}" ]]; then
    echo "SHA-256 mismatch for ${asset}: expected ${expected_sha}, got ${actual_sha}" >&2
    exit 1
  fi

  rm -rf "${dest}"
  mkdir -p "${dest}"
  tar -xzf "${tmp}/${asset}" -C "${dest}"
  printf '%s\n' "${PDFIUM_TAG}" > "${stamp}"
  echo "Installed pdfium ${platform} (${PDFIUM_TAG}) into ${dest}"
}

fetch_libvips() {
  local target="$1"
  local pkg expected_sri
  pkg="$(libvips_pkg_name "${target}")"
  expected_sri="$(libvips_sri "${target}")"
  local asset="${pkg}-${LIBVIPS_VERSION}.tgz"
  local url="${LIBVIPS_NPM_BASE}/${pkg}/-/${asset}"
  local dest="${VENDOR_DIR}/libvips/${target}"
  local stamp="${dest}/.version"

  if [[ -f "${stamp}" && "$(cat "${stamp}")" == "${LIBVIPS_VERSION}" ]]; then
    echo "libvips ${target} (${LIBVIPS_VERSION}) already present at ${dest}"
    return 0
  fi

  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' RETURN

  echo "Downloading ${asset} (${LIBVIPS_VERSION})..."
  curl -fsSL -o "${tmp}/${asset}" "${url}"

  local actual_sri
  actual_sri="$(sha512_sri_file "${tmp}/${asset}")"
  if [[ "${actual_sri}" != "${expected_sri}" ]]; then
    echo "SHA-512 SRI mismatch for ${asset}: expected ${expected_sri}, got ${actual_sri}" >&2
    exit 1
  fi

  rm -rf "${dest}"
  mkdir -p "${dest}"
  tar -xzf "${tmp}/${asset}" --strip-components=1 -C "${dest}"
  printf '%s\n' "${LIBVIPS_VERSION}" > "${stamp}"
  echo "Installed libvips ${target} (${LIBVIPS_VERSION}) into ${dest}"
}

TARGET="${1:-$(detect_platform)}"
case "${TARGET}" in
  mac-arm64|linux-x64|linux-arm64)
    fetch_pdfium "${TARGET}"
    fetch_libvips dev
    fetch_libvips "${TARGET}"
    ;;
  all)
    fetch_pdfium mac-arm64
    fetch_pdfium linux-x64
    fetch_pdfium linux-arm64
    fetch_libvips dev
    fetch_libvips mac-arm64
    fetch_libvips linux-x64
    fetch_libvips linux-arm64
    ;;
  *)
    echo "Usage: $0 [mac-arm64|linux-x64|linux-arm64|all]" >&2
    exit 1
    ;;
esac
