package tray

import (
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// menusFor is the menus of a loaded key in an unlocked vault.
func menusFor(t *testing.T) keyMenus {
	id := vaultops.IdentityView{Fingerprint: "k", Loaded: vaultops.LoadYes, PublicKey: testKey(t, "").Blob, Filepath: `C:\keys\id`}
	s := vaultUp()
	s.Listed.Identities = []vaultops.IdentityView{id}
	s.Policies = map[string]agent.KeyPolicy{"k": {Confirm: true}}
	s.Meta = map[string]agent.KeyMeta{}
	return keyMenus{state: s, sel: &id, actions: mainActions(s, &id), notify: true}
}

// commands is every command in items, and the path to it.
func commands(items []menuItem, path string, out map[uint16]string) map[uint16]string {
	for _, it := range items {
		if it.children != nil {
			commands(it.children, path+it.text+" > ", out)
		} else if it.text != "" {
			out[it.id] = path + it.text
		}
	}
	return out
}

// The context menu is short, and has all that it ever had but what is a field
// or a box in the details pane now.
func TestContextMenu(t *testing.T) {
	k := menusFor(t)
	items := k.context()
	top := 0
	for _, it := range items {
		if it.text != "" {
			top++
		}
	}
	if top != 8 {
		t.Errorf("%d items at the top", top)
	}
	got := commands(items, "", map[uint16]string{})
	for id, want := range map[uint16]string{
		idMainCopyPub: "&Copy", idMainLoad: "Un&load", idMainRename: "Re&name", idMenuConfirm: "&Ask", idMenuNotify: "Noti&fy", idMainRemove: "&Remove",
		idMenuDeploy: "&Share > ", idMenuGitHub: "&Share > ", idMenuGitLab: "&Share > ", idMenuSigning: "&Share > ", idMenuHosts: "&Share > ", idMenuSSHHost: "&Share > ",
		idMainCopyFp: "&More > ", idMainAttachCert: "&More > ", idMenuExportPPK: "&More > ", idMenuRotate: "&More > ",
	} {
		if !strings.HasPrefix(got[id], want) {
			t.Errorf("%d is at %q, not %q", id, got[id], want)
		}
	}
	if !items[4].checked || !items[5].checked {
		t.Error("what is on is not checked")
	}

	k.state.Listed.Identities[0].Meta.RetireOn = "2027-01-01"
	k.sel = &k.state.Listed.Identities[0]
	if got := commands(k.context(), "", map[uint16]string{}); got[idMenuRotateFinish] == "" || got[idMenuRotate] != "" {
		t.Errorf("replaced: %v", got)
	}
}

// Each access key in a menu is for one item.
func TestMenuAccessKeys(t *testing.T) {
	k := menusFor(t)
	for name, items := range map[string][]menuItem{"context": k.context(), "share": k.share(), "more": k.more()} {
		seen := map[string]string{}
		for _, it := range items {
			if it.text == "" {
				continue
			}
			_, after, ok := strings.Cut(it.text, "&")
			if !ok {
				t.Errorf("%s: %q has none", name, it.text)
				continue
			}
			key := strings.ToLower(after[:1])
			if seen[key] != "" {
				t.Errorf("%s: %q and %q have the same", name, seen[key], it.text)
			}
			seen[key] = it.text
		}
	}
}

// Without an agent, or busy, what needs it is greyed, and copying is not.
func TestMenuGreys(t *testing.T) {
	k := menusFor(t)
	k.state.Reachable, k.state.Policies = false, nil
	k.actions = mainActions(k.state, k.sel)
	for _, it := range k.context() {
		if on := !it.off && it.text != ""; on != (it.id == idMainCopyPub || it.text == "&More" || it.id == idMenuNotify) {
			t.Errorf("%q: on is %v", it.text, on)
		}
	}
	k = menusFor(t)
	k.busy, k.actions = true, MainActions{Copy: true}
	for _, it := range k.share() {
		if it.text != "" && !it.off {
			t.Errorf("busy: %q is on", it.text)
		}
	}
}
