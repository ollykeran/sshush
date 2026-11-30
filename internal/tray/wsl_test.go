package tray

import (
	"errors"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/version"
)

func TestWSLTemplate(t *testing.T) {
	ids := templateIDs(t, wslTemplate())
	for _, id := range []uint16{idWSLList, idWSLDetail, idWSLSetUp, idWSLRemove, idWSLAgain, idMessage, idCancel} {
		if _, ok := ids[id]; !ok {
			t.Errorf("no item %d", id)
		}
	}
}

func TestWSLDistros(t *testing.T) {
	relay := doctor.Distro{Name: "A", Relay: version.Version, Answers: true, Transport: "vsock"}
	old := relay
	old.Relay = "0.0.1"
	full := doctor.Distro{Name: "B", Version: version.Version, Type: config.AgentTypeWindows, Answers: true}
	own := doctor.Distro{Name: "C", Version: version.Version, Type: config.AgentTypeVault, Answers: true}
	for _, tt := range []struct {
		name          string
		d             wslDistro
		mark          string
		setUp, remove bool
		says          string
	}{
		{"not running", wslDistro{doctor.Distro{Name: "A"}, false}, "–", true, false, "not running"},
		{"nothing there", wslDistro{doctor.Distro{Name: "A"}, true}, "–", true, false, "not set up"},
		{"relay", wslDistro{relay, true}, "✓", false, true, "Transport: vsock"},
		{"old relay", wslDistro{old, true}, "✓", true, true, "Version: 0.0.1"},
		{"full sshush", wslDistro{full, true}, "✓", false, false, "Uses this agent"},
		{"agent of its own", wslDistro{own, true}, "–", false, false, "agent of its own"},
		{"does not answer", wslDistro{doctor.Distro{Name: "A", Err: errors.New("timed out")}, true}, "!", false, false, "timed out"},
	} {
		if got := wslRows([]wslDistro{tt.d})[0]; !strings.HasPrefix(got, tt.mark) {
			t.Errorf("%s: row %q, want %s", tt.name, got, tt.mark)
		}
		if wslCanSetUp(tt.d) != tt.setUp || wslCanRemove(tt.d) != tt.remove {
			t.Errorf("%s: set up %v, remove %v", tt.name, wslCanSetUp(tt.d), wslCanRemove(tt.d))
		}
		if got := wslDetail(tt.d); !strings.Contains(got, tt.says) {
			t.Errorf("%s: %q does not say %q", tt.name, got, tt.says)
		}
	}
}

func TestWSLQuestion(t *testing.T) {
	if got := wslQuestion("What.", "/rc", ""); strings.Contains(got, "/rc") {
		t.Errorf("no change: %q", got)
	}
	if got := wslQuestion("What.", "/rc", "+a\n"); !strings.Contains(got, "/rc changes:\n\n+a\n\nGo on?") {
		t.Errorf("%q", got)
	}
	if got := wslQuestion("What.", "/rc", strings.Repeat("+a\n", 100)); strings.Count(got, "+a") != maxDiffLines {
		t.Errorf("a long diff has %d lines", strings.Count(got, "+a"))
	}
}
