# Record VHS demo GIFs into demos/, using a throwaway HOME/config fixture
# (see demos/fixture.sh) so real ~/.ssh and ~/.config/sshush are never touched.
demo tape="all": (build "dev")
    #!/bin/bash
    set -euo pipefail
    if ! command -v vhs >/dev/null 2>&1; then
        echo "vhs not found: https://github.com/charmbracelet/vhs#installation" >&2
        exit 1
    fi
    host_os="$(go env GOOS)"
    host_arch="$(go env GOARCH)"
    bin="$(pwd)/{{ build_dir }}/${host_os}-${host_arch}"
    record() {
        # Capture before eval: eval "$(demos/fixture.sh)" takes eval's status, so a
        # fixture that failed would go unnoticed and vhs would record without it.
        local fixture
        fixture="$(demos/fixture.sh)"
        eval "$fixture"
        # The log names the program that asked: not by a path on this machine.
        mkdir -p "$HOME/.local/bin"
        cp "$bin/sshush" "$bin/sshushd" "$HOME/.local/bin/"
        export PATH="$HOME/.local/bin:$PATH"
        vhs "demos/$1.tape"
    }
    case "{{ tape }}" in
      all)
        record cli-basics
        record tui-basics
        record server-connect
        record vault
        ;;
      cli-basics|tui-basics|server-connect|vault)
        record "{{ tape }}"
        ;;
      *)
        echo "Unknown tape: {{ tape }}" >&2
        echo "Usage: just demo [cli-basics|tui-basics|server-connect|vault|all]" >&2
        exit 1
        ;;
    esac

# Take the pictures of the Windows tray, for the README and the Microsoft Store
# (see demos/tray.sh). Windows only.
demo-tray version="dev":
    bash demos/tray.sh "{{ version }}"
