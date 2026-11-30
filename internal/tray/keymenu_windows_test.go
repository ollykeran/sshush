package tray

import (
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
)

// What is chosen in a menu is done to the key it was opened on, as it was
// shown then, or not at all.
func TestMenuIsAboutItsKey(t *testing.T) {
	d, v, done := openKeys(t)
	fp := activeMain.selectedFp()
	stub(t, &osTrackMenu, func(uintptr, uint32, int32, int32, uintptr) uint16 {
		// Meanwhile somebody else turns it on, and the window hears of it.
		if err := v.agent.SetKeyPolicy(fp, agent.KeyPolicy{Confirm: true}); err != nil {
			t.Error(err)
		}
		activeMain.state.Policies = map[string]agent.KeyPolicy{fp: {Confirm: true}}
		return idMenuConfirm
	})
	onWindow(d, func() { activeMain.contextMenu(0) })
	idle(d)
	if !v.agent.KeyPolicy(fp).Confirm {
		t.Error("it was asked to be on, and is off")
	}

	stub(t, &osTrackMenu, func(uintptr, uint32, int32, int32, uintptr) uint16 {
		activeMain.fill(activeMain.rows[other(rowOf(fp))].Fingerprint)
		return idMenuConfirm
	})
	d.click(idKeyMore)
	idle(d)
	for _, id := range activeMain.rows {
		if id.Fingerprint != fp && v.agent.KeyPolicy(id.Fingerprint).Confirm {
			t.Error("done to another key")
		}
	}
	if !activeMain.statusErr {
		t.Errorf("says %q", d.text(idMainStatus))
	}
	done()
}

// The buttons drop the context menu's submenus.
func TestShareAndMoreDrop(t *testing.T) {
	d, _, done := openKeys(t)
	shown := 0
	stub(t, &osTrackMenu, func(menu uintptr, _ uint32, _, _ int32, _ uintptr) uint16 {
		n, _, _ := user32.NewProc("GetMenuItemCount").Call(menu)
		shown = int(n)
		return 0
	})
	for id, want := range map[int]int{idKeyShare: 7, idKeyMore: 5} {
		if d.click(id); shown != want {
			t.Errorf("%d has %d items, want %d", id, shown, want)
		}
	}
	done()
}
