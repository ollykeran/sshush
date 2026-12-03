package tray

import (
	"errors"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/version"
)

func withVersion(t *testing.T, v string) {
	t.Helper()
	orig := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = orig })
}

func TestRelayBehind(t *testing.T) {
	withVersion(t, "1.4.0")
	for _, tt := range []struct {
		name string
		d    doctor.Distro
		want bool
	}{
		{"older relay", doctor.Distro{Relay: "1.3.2"}, true},
		{"older relay that does not answer", doctor.Distro{Relay: "1.3.2", Answers: false}, true},
		{"this version", doctor.Distro{Relay: "1.4.0"}, false},
		{"newer relay", doctor.Distro{Relay: "1.5.0"}, false},
		{"no relay", doctor.Distro{}, false},
		{"relay that says no version", doctor.Distro{Relay: "dev"}, false},
		// A full sshush is updated in the distro, not from here.
		{"full sshush", doctor.Distro{Version: "1.3.2", Type: config.AgentTypeWindows}, false},
		{"relay beside a full sshush", doctor.Distro{Version: "1.3.2", Relay: "1.3.2", Type: config.AgentTypeWindows}, false},
		{"could not be asked", doctor.Distro{Relay: "1.3.2", Err: errors.New("timed out")}, false},
	} {
		if got := relayBehind(tt.d); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}

func TestRelayBehind_devBuildLeavesThemBe(t *testing.T) {
	withVersion(t, "dev")
	if relayBehind(doctor.Distro{Relay: "0.0.1"}) {
		t.Error("a development build updated a relay")
	}
}

func TestRelayTold(t *testing.T) {
	r := relayTold{"Ubuntu": "1.4.0", "Arch Linux": "1.3.0"}
	got := decodeRelayTold(r.encode())
	if len(got) != 2 || got["Ubuntu"] != "1.4.0" || got["Arch Linux"] != "1.3.0" {
		t.Errorf("%v", got)
	}
	for _, b := range [][]byte{nil, []byte("junk"), []byte("\t1.0\nA\t\n")} {
		if got := decodeRelayTold(b); len(got) != 0 {
			t.Errorf("%q: %v", b, got)
		}
	}
}

func TestWSLDetail_saysSetUpUpdatesAnOldRelay(t *testing.T) {
	withVersion(t, "1.4.0")
	old := wslDistro{doctor.Distro{Name: "A", Relay: "1.3.0", Answers: true}, true}
	if got := wslDetail(old); !strings.Contains(got, "Set up updates its relay.") || !wslCanSetUp(old) {
		t.Errorf("%q", got)
	}
	current := wslDistro{doctor.Distro{Name: "A", Relay: "1.4.0", Answers: true}, true}
	if got := wslDetail(current); strings.Contains(got, "updates") {
		t.Errorf("%q", got)
	}
}

func TestRelayToasts(t *testing.T) {
	withVersion(t, "1.4.0")
	for _, s := range []string{relayUpdatedText("Ubuntu"), relayFailedText("Ubuntu", "it did not answer in time"), relayAskText("Ubuntu")} {
		if !strings.Contains(s, "Ubuntu") || !strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
			t.Errorf("%q", s)
		}
	}
	if !strings.Contains(relayUpdatedText("Ubuntu"), "1.4.0") {
		t.Error("the update does not say the version")
	}
}
