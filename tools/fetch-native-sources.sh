#!/usr/bin/env bash
set -euo pipefail

# Fetch the source code of the libvips library that we ship, and of every library inside it.
# The LGPL asks us to offer this source beside each release that contains the library.
# Usage: ./tools/fetch-native-sources.sh <folder> [<folder for the licence texts>]
#
# The list of addresses is not kept here: it is read from the build recipe of exactly this
# version, which is the first file of the collection.

RECIPE_VERSION="1.3.5"
RECIPE_SHA256="f9e9ef57d817bf14c213cf8aabf6f892e338e9da561fc3a77fa3b12f72ecb625"

mkdir -p "$1"
DEST="$(cd "$1" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

download() { curl -fsSL --retry 3 -o "${DEST}/$1" "$2"; }

recipe="sharp-libvips-${RECIPE_VERSION}.tar.gz"
download "${recipe}" "https://github.com/lovell/sharp-libvips/archive/refs/tags/v${RECIPE_VERSION}.tar.gz"
echo "${RECIPE_SHA256}  ${DEST}/${recipe}" | shasum -a 256 -c - >/dev/null
tar -xzf "${DEST}/${recipe}" -C "${WORK}"
recipe_dir="${WORK}/sharp-libvips-${RECIPE_VERSION}"

# Two small functions of the recipe that shorten a version inside an address.
without_patch() { echo "${1%.[[:digit:]]*}"; }
without_prerelease() { echo "${1%-[[:alnum:]]*}"; }
# shellcheck source=/dev/null
source "${recipe_dir}/versions.properties"

# shellcheck disable=SC2016 # the recipe's own text is searched, with its variables in it
sed -nE 's/^ *\$CURL (https[^|]*[^| ]) *(\|.*)$/\1 \2/p' "${recipe_dir}/build/posix.sh" | while read -r line; do
  address="$(eval "echo ${line%% |*}")"
  name="$(sed -nE 's/.*\$\{DEPS\}\/([a-z0-9-]+).*/\1/p' <<<"${line}")"
  if [[ -z "${name}" ]]; then # a patch for the library before it
    download "$(basename "${address}")" "${address}"
    continue
  fi
  file="${name}-$(basename "${address}")"
  echo "${file}"
  download "${file}" "${address}"
done

[[ $# -lt 2 ]] && exit 0
mkdir -p "$2"
for archive in "${DEST}"/*.tar.*; do
  name="$(basename "${archive}" | sed -E 's/-.*//')"
  case "$(basename "${archive}")" in
    sharp-libvips*) continue ;;
    proxy-libintl*) name="proxy-libintl" ;;
    zlib-ng*) name="zlib-ng" ;;
  esac
  depth=2; [[ "${name}" == vips ]] && depth=4 # libnsgif lies deep inside libvips
  rm -rf "${WORK}/one" && mkdir "${WORK}/one"
  tar -xf "${archive}" -C "${WORK}/one" --strip-components=1
  (
    cd "${WORK}/one"
    find . -maxdepth "${depth}" -type f \( -iname 'COPYING*' -o -iname 'LICEN[CS]E*' -o -iname 'COPYRIGHT*' \
      -o -iname 'PATENTS' -o -iname 'FTL.TXT' -o -iname 'README.ijg' \) | LC_ALL=C sort | while read -r text; do
      printf '===== %s\n\n' "${text#./}"
      cat "${text}"
      printf '\n'
    done
  ) >"$2/${name}.txt"
  [[ -s "$2/${name}.txt" ]] || { echo "No licence text found in ${archive}" >&2; exit 1; }
done
