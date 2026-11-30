#!/usr/bin/env bash
# Fills in the package manager manifests for a release: winget, Scoop and
# Chocolatey. Called by `just manifests` and the workflows.
#
#   scripts/manifests.sh all       <version> <checksums.txt> <out_dir>
#   scripts/manifests.sh selfcheck <out_dir>
#
# all writes out_dir/winget, out_dir/scoop and out_dir/chocolatey from the
# templates in packaging/, with the hashes of the release's MSIs and zips taken
# from its checksums.txt. selfcheck does it with made-up hashes, for CI.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() { echo "manifests: $*" >&2; exit 1; }

# hash_of prints the SHA-256 of file in a checksums.txt. Anything but 64 hex
# digits is refused: a manifest without a hash would install whatever it got.
hash_of() {
  local sum
  sum="$(awk -v f="$2" '{ sub(/\r$/, ""); n = $2; sub(/^\*/, "", n) } n == f { print $1 }' "$1")"
  [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || die "no one SHA-256 for $2 in $1"
  echo "$sum"
}

# The exits are spelled out because set -e is off inside an if, as in selfcheck.
all() {
  local version="${1#v}" checksums="$2" out="$3"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "$1 is not a release version"
  [ -f "$checksums" ] || die "$checksums not found"
  local base="https://github.com/ollykeran/sshush/releases/download/v$version"
  local msi_x64 msi_arm64 zip_x64 zip_arm64
  msi_x64="$(hash_of "$checksums" "sshush-$version-windows-amd64.msi")" || exit 1
  msi_arm64="$(hash_of "$checksums" "sshush-$version-windows-arm64.msi")" || exit 1
  zip_x64="$(hash_of "$checksums" "sshush-$version-windows-amd64.zip")" || exit 1
  zip_arm64="$(hash_of "$checksums" "sshush-$version-windows-arm64.zip")" || exit 1
  local msi_version code_x64 code_arm64
  msi_version="$(bash "$here/scripts/msi.sh" version "$version")" || exit 1
  code_x64="$(bash "$here/scripts/msi.sh" product-code "$version" amd64)" || exit 1
  code_arm64="$(bash "$here/scripts/msi.sh" product-code "$version" arm64)" || exit 1

  local dir template file
  for dir in winget scoop chocolatey; do
    rm -rf "${out:?}/$dir"
    for template in "$here/packaging/$dir"/*.in "$here/packaging/$dir"/tools/*.in; do
      [ -f "$template" ] || continue
      file="$out/$dir/${template#"$here/packaging/$dir/"}"
      file="${file%.in}"
      mkdir -p "$(dirname "$file")"
      # None of these hold characters sed would read: versions, URLs and hashes.
      sed -e "s|@VERSION@|$version|g" -e "s|@MSI_VERSION@|$msi_version|g" \
        -e "s|@BASE_URL@|$base|g" \
        -e "s|@MSI_SHA256_X64@|$msi_x64|g" -e "s|@MSI_SHA256_ARM64@|$msi_arm64|g" \
        -e "s|@ZIP_SHA256_X64@|$zip_x64|g" -e "s|@ZIP_SHA256_ARM64@|$zip_arm64|g" \
        -e "s|@PRODUCT_CODE_X64@|$code_x64|g" -e "s|@PRODUCT_CODE_ARM64@|$code_arm64|g" \
        "$template" >"$file"
      if grep -qE '@[A-Z0-9_]+@' "$file"; then
        die "unfilled placeholder in $file: $(grep -oE '@[A-Z0-9_]+@' "$file" | head -1)"
      fi
      echo "Wrote $file"
    done
  done
}

selfcheck() {
  local out="$1" f
  mkdir -p "$out"
  for f in amd64.msi arm64.msi amd64.zip arm64.zip; do
    printf '%s  sshush-1.2.3-windows-%s\n' "$(printf '%s' "$f" | sha256sum | cut -c1-64)" "$f"
  done >"$out/checksums.txt"
  all 1.2.3 "$out/checksums.txt" "$out"
  # A release without its MSIs must not become a manifest.
  if (all 1.2.4 "$out/checksums.txt" "$out/missing") >/dev/null 2>&1; then
    die "manifests were written without checksums"
  fi
}

cmd="${1:-}"
shift || true
case "$cmd" in
  all)       [ $# -eq 3 ] || die "usage: all <version> <checksums.txt> <out_dir>"; all "$@" ;;
  selfcheck) [ $# -eq 1 ] || die "usage: selfcheck <out_dir>"; selfcheck "$@" ;;
  *) die "usage: manifests.sh all|selfcheck ..." ;;
esac
