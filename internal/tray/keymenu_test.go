package tray

import (
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// menuState is an unlocked vault with a loaded key.
func menuState(t *testing.T) (MainState, *vaultops.IdentityView) {
	id := vaultops.IdentityView{Fingerprint: "k", Loaded: vaultops.LoadYes, PublicKey: testKey(t, "").Blob, Filepath: `C:\keys\id`}
	s := vaultUp()
	s.Listed.Identities = []vaultops.IdentityView{id}
	s.Meta = map[string]agent.KeyMeta{}
	return s, &s.Listed.Identities[0]
}

func menuIDs(items []menuItem) []uint16 {
	var ids []uint16
	for _, it := range items {
		if it.text != "" {
			ids = append(ids, it.id)
		}
	}
	return ids
}

// The menu has what has no control of its own, and nothing that has.
func TestKeyMenu(t *testing.T) {
	s, sel := menuState(t)
	got := menuIDs(keyMenu(s, sel, mainActions(s, sel), false))
	want := []uint16{idMenuDeploy, idMenuGitHub, idMenuGitLab, idMenuSigning, idMenuHosts, idMenuSSHHost, idMenuRotate, idMenuExportPPK}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, id := range slices.Concat(paneControls, detailsControls, dataControls) {
		if slices.Contains(got, id) {
			t.Errorf("%d is in the details pane too", id)
		}
	}
	sel.Meta.RetireOn = "2027-01-01"
	if got := menuIDs(keyMenu(s, sel, mainActions(s, sel), false)); !slices.Contains(got, idMenuRotateFinish) || slices.Contains(got, idMenuRotate) {
		t.Errorf("replaced: %v", got)
	}
}

// Each access key is for one item.
func TestMenuAccessKeys(t *testing.T) {
	s, sel := menuState(t)
	for _, retire := range []string{"", "2027-01-01"} {
		sel.Meta.RetireOn = retire
		seen := map[string]string{}
		for _, it := range keyMenu(s, sel, mainActions(s, sel), false) {
			if it.text == "" {
				continue
			}
			_, after, ok := strings.Cut(it.text, "&")
			if !ok {
				t.Errorf("%q has none", it.text)
				continue
			}
			key := strings.ToLower(after[:1])
			if seen[key] != "" {
				t.Errorf("%q and %q have the same", seen[key], it.text)
			}
			seen[key] = it.text
		}
	}
}

// Without an agent, or busy, what needs it is greyed. Exporting reads a file.
func TestMenuGreys(t *testing.T) {
	s, sel := menuState(t)
	for _, it := range keyMenu(s, sel, MainActions{}, true) {
		if it.text != "" && !it.off {
			t.Errorf("busy: %q is on", it.text)
		}
	}
	s.Reachable = false
	for _, it := range keyMenu(s, sel, MainActions{ExportPPK: true}, false) {
		if it.text != "" && it.off != (it.id != idMenuExportPPK) {
			t.Errorf("no agent: %q off is %v", it.text, it.off)
		}
	}
}
