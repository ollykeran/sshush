# Build binaries: `just build linux`, `just build darwin`, `just build windows`, `just build windows-all`, `just build all`
build arch="": deps
    #!/bin/bash
    set -euo pipefail
    build_local() {
      local os="$1" goarch="$2" out_dir="$3"
      shift 3
      mkdir -p "$out_dir"
      local ext=""
      if [ "$os" = "windows" ]; then ext=".exe"; fi
      # runtime/secret, where Go has it: securemem.Do erases what work on
      # secrets leaves in registers, on the stack and in the heap.
      local experiment="${GOEXPERIMENT:-}"
      if [ "$os" = "linux" ] && { [ "$goarch" = "amd64" ] || [ "$goarch" = "arm64" ]; }; then
        experiment="${experiment:+$experiment,}runtimesecret"
      fi
      GOEXPERIMENT="$experiment" CGO_ENABLED=0 GOOS="$os" GOARCH="$goarch" go build "$@" -ldflags "-X github.com/ollykeran/sshush/internal/version.Version={{ version }}" -o "$out_dir/sshushd$ext" ./cmd/sshushd
      GOEXPERIMENT="$experiment" CGO_ENABLED=0 GOOS="$os" GOARCH="$goarch" go build "$@" -ldflags "-X github.com/ollykeran/sshush/internal/version.Version={{ version }}" -o "$out_dir/sshush$ext" ./cmd/sshush
      GOEXPERIMENT="$experiment" CGO_ENABLED=0 GOOS="$os" GOARCH="$goarch" go build "$@" -ldflags "-X github.com/ollykeran/sshush/internal/version.Version={{ version }}" -o "$out_dir/sshush-sign$ext" ./cmd/sshush-sign
      if [ "$os" = "windows" ]; then
        # GUI subsystem: Windows opens no console window for the tray.
        CGO_ENABLED=0 GOOS="$os" GOARCH="$goarch" go build "$@" -ldflags "-H=windowsgui -X github.com/ollykeran/sshush/internal/version.Version={{ version }}" -o "$out_dir/sshush-tray$ext" ./cmd/sshush-tray
        build_wsl_relay "$out_dir" "$@"
      fi
    }
    # What "sshush wsl setup" puts into a distro: Linux programs that come with
    # the Windows ones.
    build_wsl_relay() {
      local out_dir="$1" goarch
      shift
      mkdir -p "$out_dir"
      for goarch in amd64 arm64; do
        CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build "$@" -trimpath -ldflags "-s -w -X github.com/ollykeran/sshush/internal/version.Version={{ version }}" -o "$out_dir/sshush-wsl-relay-linux-$goarch" ./cmd/sshush-wsl-relay
      done
    }
    case "{{ arch }}" in
      dev)
        # Host build with VCS auto-versioning disabled, so ldflags Version
        # (default "dev") sticks instead of being overwritten by Go's git
        # pseudo-version stamping. Use this for local runs/demos where
        # `sshush selftest`'s release-checksum check should stay a no-op.
        host_os="$(go env GOOS)"
        host_arch="$(go env GOARCH)"
        echo "Building ${host_os}/${host_arch} (host, dev)..."
        build_local "$host_os" "$host_arch" "{{ build_dir }}/${host_os}-${host_arch}" -buildvcs=false
        ;;
      linux)
        echo "Building linux/amd64..."
        build_local linux amd64 "{{ build_dir }}/linux-amd64"
        ;;
      darwin|darwin-arm64)
        echo "Building darwin/arm64..."
        build_local darwin arm64 "{{ build_dir }}/darwin-arm64"
        ;;
      darwin-amd64)
        echo "Building darwin/amd64..."
        build_local darwin amd64 "{{ build_dir }}/darwin-amd64"
        ;;
      darwin-all)
        echo "Building darwin/arm64..."
        build_local darwin arm64 "{{ build_dir }}/darwin-arm64"
        echo "Building darwin/amd64..."
        build_local darwin amd64 "{{ build_dir }}/darwin-amd64"
        ;;
      windows)
        echo "Building windows/amd64..."
        build_local windows amd64 "{{ build_dir }}/windows-amd64"
        ;;
      windows-arm64)
        echo "Building windows/arm64..."
        build_local windows arm64 "{{ build_dir }}/windows-arm64"
        ;;
      windows-all)
        echo "Building windows/amd64..."
        build_local windows amd64 "{{ build_dir }}/windows-amd64"
        echo "Building windows/arm64..."
        build_local windows arm64 "{{ build_dir }}/windows-arm64"
        ;;
      wsl-relay)
        echo "Building the WSL relay..."
        build_wsl_relay "{{ build_dir }}/windows-amd64"
        ;;
      all)
        echo "Building linux/amd64..."
        build_local linux amd64 "{{ build_dir }}/linux-amd64"
        echo "Building darwin/arm64..."
        build_local darwin arm64 "{{ build_dir }}/darwin-arm64"
        echo "Building darwin/amd64..."
        build_local darwin amd64 "{{ build_dir }}/darwin-amd64"
        echo "Building windows/amd64..."
        build_local windows amd64 "{{ build_dir }}/windows-amd64"
        echo "Building windows/arm64..."
        build_local windows arm64 "{{ build_dir }}/windows-arm64"
        ;;
      "")
        host_os="$(go env GOOS)"
        host_arch="$(go env GOARCH)"
        echo "Building ${host_os}/${host_arch} (host, default)..."
        build_local "$host_os" "$host_arch" "{{ build_dir }}/${host_os}-${host_arch}"
        ;;
      *)
        echo "Unknown arch: {{ arch }}" >&2
        echo "Usage: just build [linux|darwin|darwin-arm64|darwin-amd64|darwin-all|windows|windows-arm64|windows-all|wsl-relay|all|dev]" >&2
        exit 1
        ;;
    esac

# `just pkg msix` needs the Windows SDK and `just pkg msi` WiX, so `all` leaves them out; see
# packaging/msix/README.md and packaging/msi/README.md.
# Package: `just pkg tarball`, `just pkg zip-windows`, `just pkg msix`, `just pkg deb`, `just pkg all`
pkg target="": (build "linux")
    #!/bin/bash
    set -euo pipefail
    make_tarball() {
      local src_dir="$1" suffix="$2"
      tar czf "{{ build_dir }}/sshush-{{ version }}-${suffix}.tar.gz" -C "{{ build_dir }}/${src_dir}" sshush sshushd sshush-sign
    }
    # Windows users expect a zip. Uses zip when installed, python3's zipfile otherwise.
    make_zip() {
      local src_dir="$1" suffix="$2"
      local out="$(cd "{{ build_dir }}" && pwd)/sshush-{{ version }}-${suffix}.zip"
      rm -f "$out"
      if command -v zip >/dev/null 2>&1; then
        (cd "{{ build_dir }}/${src_dir}" && zip -q "$out" sshush.exe sshushd.exe sshush-sign.exe sshush-tray.exe sshush-wsl-relay-linux-amd64 sshush-wsl-relay-linux-arm64)
      else
        (cd "{{ build_dir }}/${src_dir}" && python3 -m zipfile -c "$out" sshush.exe sshushd.exe sshush-sign.exe sshush-tray.exe sshush-wsl-relay-linux-amd64 sshush-wsl-relay-linux-arm64)
      fi
    }
    case "{{ target }}" in
      tarball)
        echo "Creating Linux amd64 tarball..."
        make_tarball "linux-amd64" "linux-amd64"
        ;;
      tarball-darwin-arm64)
        just build darwin-arm64
        echo "Creating macOS arm64 tarball..."
        make_tarball "darwin-arm64" "darwin-arm64"
        ;;
      tarball-darwin-amd64)
        just build darwin-amd64
        echo "Creating macOS amd64 tarball..."
        make_tarball "darwin-amd64" "darwin-amd64"
        ;;
      zip-windows)
        just build windows-all
        echo "Creating Windows zips..."
        make_zip "windows-amd64" "windows-amd64"
        make_zip "windows-arm64" "windows-arm64"
        ;;
      msi)
        # WiX builds it, on Windows; see packaging/msi/README.md.
        just build windows-all
        for goarch in amd64 arm64; do
          bash scripts/msi.sh build "{{ version }}" "$goarch" "{{ build_dir }}/windows-$goarch" "{{ build_dir }}/sshush-{{ version }}-windows-$goarch.msi"
        done
        ;;
      msix)
        # The Windows SDK's makeappx packs it, so this runs on Windows (or WSL
        # with the SDK installed); see packaging/msix/README.md.
        just build windows
        echo "Creating Windows amd64 MSIX..."
        bash scripts/msix.sh stage "{{ version }}" x64 "{{ build_dir }}/windows-amd64" "{{ build_dir }}/msix-amd64"
        bash scripts/msix.sh pack "{{ build_dir }}/msix-amd64" "{{ build_dir }}/sshush-{{ version }}-windows-amd64.msix"
        ;;
      tarball-all)
        just build darwin-all
        echo "Creating Linux amd64 tarball..."
        make_tarball "linux-amd64" "linux-amd64"
        echo "Creating macOS arm64 tarball..."
        make_tarball "darwin-arm64" "darwin-arm64"
        echo "Creating macOS amd64 tarball..."
        make_tarball "darwin-amd64" "darwin-amd64"
        ;;
      deb)
        echo "Building .deb package..."
        VERSION={{ version }} nfpm pkg --packager deb --target {{ build_dir }}/sshush-{{ version }}-amd64.deb
        ;;
      rpm)
        echo "Building .rpm package..."
        VERSION={{ version }} nfpm pkg --packager rpm --target {{ build_dir }}/sshush-{{ version }}-amd64.rpm
        ;;
      source)
        echo "Building source RPM..."
        VERSION={{ version }} nfpm pkg --packager srpm --target {{ build_dir }}/sshush-{{ version }}.src.rpm
        ;;
      archlinux|arch)
        echo "Building Arch Linux package..."
        VERSION={{ version }} nfpm pkg --packager archlinux --target {{ build_dir }}/sshush-{{ version }}-amd64.pkg.tar.zst
        ;;
      all)
        echo "Creating Linux amd64 tarball..."
        make_tarball "linux-amd64" "linux-amd64"
        just build darwin-all
        echo "Creating macOS arm64 tarball..."
        make_tarball "darwin-arm64" "darwin-arm64"
        echo "Creating macOS amd64 tarball..."
        make_tarball "darwin-amd64" "darwin-amd64"
        just build windows-all
        echo "Creating Windows zips..."
        make_zip "windows-amd64" "windows-amd64"
        make_zip "windows-arm64" "windows-arm64"
        echo "Building .deb package..."
        VERSION={{ version }} nfpm pkg --packager deb --target {{ build_dir }}/sshush-{{ version }}-amd64.deb
        echo "Building .rpm package..."
        VERSION={{ version }} nfpm pkg --packager rpm --target {{ build_dir }}/sshush-{{ version }}-amd64.rpm
        echo "Building source RPM..."
        VERSION={{ version }} nfpm pkg --packager srpm --target {{ build_dir }}/sshush-{{ version }}.src.rpm
        echo "Building Arch Linux package..."
        VERSION={{ version }} nfpm pkg --packager archlinux --target {{ build_dir }}/sshush-{{ version }}-amd64.pkg.tar.zst
        ;;
      "")
        echo "Usage: just pkg [tarball|tarball-darwin-arm64|tarball-darwin-amd64|tarball-all|zip-windows|msi|msix|deb|rpm|source|archlinux|all]" >&2
        exit 1
        ;;
      *)
        echo "Unknown target: {{ target }}" >&2
        echo "Usage: just pkg [tarball|tarball-darwin-arm64|tarball-darwin-amd64|tarball-all|zip-windows|msi|msix|deb|rpm|source|archlinux|all]" >&2
        exit 1
        ;;
    esac

# Unsigned and unpacked, so it needs Developer Mode but not the Windows SDK.
# Install the Windows build as an MSIX package for this user, to try the Store package
msix-dev:
    #!/bin/bash
    set -euo pipefail
    just build windows
    bash scripts/msix.sh stage "{{ version }}" x64 "{{ build_dir }}/windows-amd64" "{{ build_dir }}/msix-amd64"
    bash scripts/msix.sh register "{{ build_dir }}/msix-amd64"

# Needs `bash scripts/msix.sh trust` once per machine; see packaging/msix/README.md.
# Pack, sign with a local test certificate and install the MSIX, as the Store would
msix-local:
    #!/bin/bash
    set -euo pipefail
    just build windows
    msix="{{ build_dir }}/sshush-{{ version }}-windows-amd64.msix"
    bash scripts/msix.sh tools >/dev/null
    bash scripts/msix.sh stage "{{ version }}" x64 "{{ build_dir }}/windows-amd64" "{{ build_dir }}/msix-amd64"
    bash scripts/msix.sh pack "{{ build_dir }}/msix-amd64" "$msix"
    bash scripts/msix.sh sign "$msix"
    bash scripts/msix.sh install "$msix"

# Validate build artifacts exist and have correct format
check-artifacts ver="dev":
    #!/bin/bash
    set -euo pipefail
    dir="{{ build_dir }}"
    pass=0; fail=0
    check() {
        local file="$1" expected_type="$2"
        if [ ! -f "$file" ]; then
            echo "MISS  $file"
            fail=$((fail + 1)); return
        fi
        actual=$(file -b "$file")
        if echo "$actual" | grep -qi "$expected_type"; then
            echo "OK    $file  ($actual)"
            pass=$((pass + 1))
        else
            echo "FAIL  $file  (expected $expected_type, got $actual)"
            fail=$((fail + 1))
        fi
    }
    echo "Checking artifacts for version {{ ver }}..."
    echo
    check "$dir/linux-amd64/sshush"                     "ELF"
    check "$dir/linux-amd64/sshushd"                    "ELF"
    check "$dir/linux-amd64/sshush-sign"                "ELF"
    check "$dir/darwin-arm64/sshush"                    "Mach-O"
    check "$dir/darwin-arm64/sshushd"                   "Mach-O"
    check "$dir/darwin-arm64/sshush-sign"               "Mach-O"
    check "$dir/darwin-amd64/sshush"                    "Mach-O"
    check "$dir/darwin-amd64/sshushd"                   "Mach-O"
    check "$dir/darwin-amd64/sshush-sign"               "Mach-O"
    for goarch in amd64:x86-64 arm64:aarch64; do
        win="$dir/windows-${goarch%%:*}"
        for bin in sshush sshushd sshush-sign sshush-tray; do
            # file says Aarch64 or ARM64, depending on its version.
            check "$win/$bin.exe" "PE32+.*\(${goarch##*:}\|${goarch%%:*}\)"
        done
        check "$win/sshush-wsl-relay-linux-amd64" "ELF"
        check "$win/sshush-wsl-relay-linux-arm64" "ELF"
    done
    check "$dir/sshush-{{ ver }}-linux-amd64.tar.gz"   "gzip"
    check "$dir/sshush-{{ ver }}-darwin-arm64.tar.gz"  "gzip"
    check "$dir/sshush-{{ ver }}-darwin-amd64.tar.gz"  "gzip"
    check "$dir/sshush-{{ ver }}-windows-amd64.zip"    "Zip archive"
    check "$dir/sshush-{{ ver }}-windows-arm64.zip"    "Zip archive"
    check "$dir/sshush-{{ ver }}-amd64.deb"            "Debian"
    check "$dir/sshush-{{ ver }}-amd64.rpm"            "RPM"
    check "$dir/sshush-{{ ver }}.src.rpm"              "RPM"
    check "$dir/sshush-{{ ver }}-amd64.pkg.tar.zst"    "Zstandard"
    echo
    echo "$pass passed, $fail failed"
    [ "$fail" -eq 0 ]

# Write checksums.txt: the SHA-256 of every built binary and release package
checksums:
    #!/bin/bash
    set -euo pipefail
    shopt -s nullglob
    dir="{{ build_dir }}"
    out="$dir/checksums.txt"
    {
        for plat in linux-amd64 darwin-arm64 darwin-amd64 windows-amd64 windows-arm64; do
            # sshush-tray is built for Windows only; the -f check skips it elsewhere.
            for bin in sshush sshushd sshush-sign sshush-tray; do
                f="$dir/$plat/$bin"
                # Listed as bin-os-arch, without .exe: what `sshush selftest`
                # looks up (see platformKeyFor in internal/version).
                case "$plat" in windows-*) f="$f.exe" ;; esac
                if [ -f "$f" ]; then
                    printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$bin-$plat"
                fi
            done
        done
        # The packages attached to the release, so `sha256sum -c --ignore-missing
        # checksums.txt` checks whichever were downloaded.
        # In a subshell: a cd here would also move the mv below into $dir.
        (
            cd "$dir"
            for f in sshush-*.tar.gz sshush-*.zip sshush-*.msi sshush-*.deb sshush-*.rpm sshush-*.pkg.tar.zst; do
                sha256sum "$f"
            done
        )
    } > "$out.tmp"
    mv "$out.tmp" "$out"
    echo "Wrote $(wc -l < "$out") checksums to $out"

# Needs checksums.txt, with the MSIs and zips in it; see packaging/winget/README.md.
# Fill in the winget, Scoop and Chocolatey manifests for a release, in build/manifests
manifests ver:
    bash scripts/manifests.sh all "{{ ver }}" "{{ build_dir }}/checksums.txt" "{{ build_dir }}/manifests"

# Remove all build artifacts
clean:
    rm -rf {{ build_dir }}
