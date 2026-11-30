#!/usr/bin/env bash
# Builds sshush's MSI with WiX. Called by `just pkg msi` and the workflows.
#
#   scripts/msi.sh version      <version>
#   scripts/msi.sh product-code <version> <arch>
#   scripts/msi.sh tools        <dir>
#   scripts/msi.sh build        <version> <arch> <bin_dir> <msi_file>
#
# version prints the MSI version a release version becomes. product-code prints
# the package's ProductCode, which the winget manifest needs. tools installs
# WiX into dir, which needs the .NET SDK; nothing is installed elsewhere.
# build makes the MSI for arch (amd64 or arm64) from the binaries in bin_dir,
# with $WIX or the wix on PATH. build runs on Windows (Git Bash), the rest
# anywhere.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The version sshush.wxs is written for and tested with. WiX 6 and later come
# with a maintenance fee to agree to, so this is not simply the latest.
wix_version="${WIX_VERSION:-4.0.6}"

die() { echo "msi: $*" >&2; exit 1; }

# msi_version is scripts/msix.sh's, which sorts a pre-release before its
# release: Windows Installer ignores the fourth part, so upgrades need it in
# the third.
msi_version() {
  local v major minor _
  v="$(bash "$here/scripts/msix.sh" version "$1")"
  IFS=. read -r major minor _ <<<"$v"
  if [ "$major" -gt 255 ] || [ "$minor" -gt 255 ]; then
    die "$1 does not fit an MSI version (major and minor at most 255)"
  fi
  echo "${v%.*}"
}

check_arch() {
  case "$1" in
    amd64|arm64) ;;
    *) die "unknown architecture $1: amd64 or arm64" ;;
  esac
}

# product_code is made from the version and architecture (a version 5 UUID), so
# that the winget manifest can name it without reading the MSI. Two builds of
# one version share it, so anything but a release version, which is built more
# than once, gets a new one each time instead (*).
product_code() {
  check_arch "$2"
  if ! [[ "${1#v}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo '*'
    return
  fi
  local variant hash
  hash="$(printf 'https://github.com/ollykeran/sshush/msi/%s/%s' "${1#v}" "$2" | sha1sum | cut -c1-32)"
  variant=$(( (16#${hash:16:1} & 3) | 8 ))
  printf '{%s-%s-5%s-%x%s-%s}\n' "${hash:0:8}" "${hash:8:4}" "${hash:13:3}" "$variant" "${hash:17:3}" "${hash:20:12}" | tr a-f A-F
}

tools() {
  DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false \
    dotnet tool update wix --version "$wix_version" --tool-path "$1"
}

windows_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

build() {
  local version="$1" arch="$2" bin_dir="$3" msi="$4" exe platform="$2"
  check_arch "$arch"
  if [ "$arch" = amd64 ]; then platform=x64; fi
  local wix="${WIX:-wix}"
  # A folder set by WiX 3's installer, not a program.
  if [ -d "$wix" ]; then wix=wix; fi
  command -v "$wix" >/dev/null 2>&1 || die "wix not found: run 'scripts/msi.sh tools <dir>' and put <dir> on PATH, or set WIX"
  for exe in sshush.exe sshushd.exe sshush-sign.exe sshush-tray.exe sshush-wsl-relay-linux-amd64 sshush-wsl-relay-linux-arm64; do
    [ -f "$bin_dir/$exe" ] || die "$bin_dir/$exe not found; run just build windows-all first"
  done
  local msiv code
  msiv="$(msi_version "$version")"
  code="$(product_code "$version" "$arch")"
  mkdir -p "$(dirname "$msi")"
  rm -f "$msi"
  "$wix" build "$(windows_path "$here/packaging/msi/sshush.wxs")" -arch "$platform" -pdbtype none \
    -d "MsiVersion=$msiv" -d "ReleaseVersion=${version#v}" -d "ProductCode=$code" \
    -d "BinDir=$(windows_path "$(cd "$bin_dir" && pwd)")" \
    -d "IconFile=$(windows_path "$here/internal/tray/icons/keys.ico")" \
    -o "$(windows_path "$msi")"
  echo "Built $msi ($msiv, $code)"
}

cmd="${1:-}"
shift || true
case "$cmd" in
  version)      [ $# -eq 1 ] || die "usage: version <version>"; msi_version "$1" ;;
  product-code) [ $# -eq 2 ] || die "usage: product-code <version> <arch>"; product_code "$1" "$2" ;;
  tools)        [ $# -eq 1 ] || die "usage: tools <dir>"; tools "$1" ;;
  build)        [ $# -eq 4 ] || die "usage: build <version> <arch> <bin_dir> <msi_file>"; build "$@" ;;
  *) die "usage: msi.sh version|product-code|tools|build ..." ;;
esac
