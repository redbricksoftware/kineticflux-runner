#!/usr/bin/env bash
set -euo pipefail

# Put the built programs and everything they need into one folder that can be moved anywhere.
# Usage: ./tools/package.sh <mac-arm64|linux-x64|linux-arm64> <folder with the programs> <new folder>
#
#   bin/kf-worker, bin/kf-native-helper   the helper is started by kf-worker for images and PDFs
#   lib/                                  libvips, which its user may replace (LGPL)
#   vendor/pdfium/<platform>/lib/         PDFium
#   LICENSE, THIRD_PARTY_NOTICES.txt

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
platform="$1"
programs="$2"
dest="$3"

mkdir -p "${dest}/bin" "${dest}/lib" "${dest}/vendor/pdfium/${platform}/lib"
install -m 755 "${programs}/kf-worker" "${programs}/kf-native-helper" "${dest}/bin/"
install -m 644 "${ROOT}/vendor/libvips/${platform}/lib/"libvips-cpp.* "${dest}/lib/"
install -m 644 "${ROOT}/vendor/pdfium/${platform}/lib/"libpdfium.* "${dest}/vendor/pdfium/${platform}/lib/"
install -m 644 "${ROOT}/LICENSE" "${ROOT}/THIRD_PARTY_NOTICES.txt" "${dest}/"
