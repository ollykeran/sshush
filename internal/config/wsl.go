package config

import (
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/style"
)

// TransportAuto is the default [agent].windows_transport. The values are the
// bridge package's, which this package cannot import.
const TransportAuto = "auto"

var windowsTransports = []string{TransportAuto, "vsock", "mux", "exec"}

// DefaultHyperVPort is the Hyper-V socket port the agent on Windows serves
// WSL2 on unless [agent].hyperv_port says otherwise.
const DefaultHyperVPort = 47122

// windowsTransport checks [agent].windows_transport.
func windowsTransport(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return TransportAuto, nil
	}
	if !slices.Contains(windowsTransports, v) {
		return "", style.NewOutput().
			Error("[agent].windows_transport must be \"auto\", \"vsock\", \"mux\" or \"exec\"").
			AsError()
	}
	return v, nil
}

// hyperVPort is [agent].hyperv_port, the default when the file leaves it out
// and 0 off Windows, where there is no such thing. Ports below 1024 are left
// to the system, as they are in Linux.
func (a agentSection) hyperVPort() (uint32, error) {
	port := int64(DefaultHyperVPort)
	if a.HyperVPort != nil {
		port = *a.HyperVPort
	}
	if port != 0 && (port < 1024 || port > 1<<31-1) {
		return 0, style.NewOutput().
			Error("[agent].hyperv_port must be 0, for none, or from 1024 to 2147483647").
			AsError()
	}
	if goruntime.GOOS != "windows" {
		return 0, nil
	}
	return uint32(port), nil
}
