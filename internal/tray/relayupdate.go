package tray

import (
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/version"
)

// When sshush on Windows is updated, however it was installed (the MSI, winget
// or the Store), the sshush-wsl-relay it gave a distro is the old one until it
// is given the new. The tray does that as each distro is first seen running:
// the relay is the tray's own, put there with the user's leave, so it is
// updated without asking, unless the distro's startup file would change too.
// Then the user is told how, once for each version. What is decided is worked
// out here, so it is tested on every OS; relayupdate_windows.go does it.

// relayUpdateValue is the registry value relayTold is kept in.
const relayUpdateValue = "RelayUpdate"

// relayBehind reports whether d has a relay of an older sshush than this.
func relayBehind(d doctor.Distro) bool {
	return d.Err == nil && d.UsesRelay() && version.Older(d.Relay)
}

// relayTold is the distros the user was told how to update, and to which
// version.
type relayTold map[string]string

func (r relayTold) encode() []byte {
	names := make([]string, 0, len(r))
	for n := range r {
		names = append(names, n)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + "\t" + r[n] + "\n")
	}
	return []byte(b.String())
}

func decodeRelayTold(b []byte) relayTold {
	r := relayTold{}
	for _, line := range strings.Split(string(b), "\n") {
		if n, v, ok := strings.Cut(line, "\t"); ok && n != "" && v != "" {
			r[n] = v
		}
	}
	return r
}

// What the toasts say.
func relayUpdatedText(distro string) string {
	return "Updated the relay in " + distro + " to sshush " + version.Version + "."
}

func relayFailedText(distro, err string) string {
	return "Could not update the relay in " + distro + ": " + err + ". Settings > WSL > Set up tries again."
}

func relayAskText(distro string) string {
	return "The relay in " + distro + " is an older sshush. Updating it changes its shell's startup file: Settings > WSL > Set up shows how."
}
