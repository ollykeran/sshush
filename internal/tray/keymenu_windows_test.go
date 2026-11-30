package tray

import "testing"

// What is chosen in a menu is done to the key it was opened on, or not at all.
func TestMenuIsAboutItsKey(t *testing.T) {
	d, _, done := openKeys(t)
	fp := activeMain.selectedFp()
	stub(t, &osTrackMenu, func(uintptr, uint32, int32, int32, uintptr) uint16 {
		activeMain.fill(activeMain.rows[other(rowOf(fp))].Fingerprint)
		return idMainCopyFp
	})
	stub(t, &osCopy, func(string) error { t.Error("done to another key"); return nil })
	d.click(idKeyMore)
	idle(d)
	if !activeMain.statusErr {
		t.Errorf("says %q", d.text(idMainStatus))
	}
	done()
}

// The button and a right-click have the same menu.
func TestOneMenu(t *testing.T) {
	d, _, done := openKeys(t)
	shown := 0
	stub(t, &osTrackMenu, func(menu uintptr, _ uint32, _, _ int32, _ uintptr) uint16 {
		n, _, _ := user32.NewProc("GetMenuItemCount").Call(menu)
		shown = int(n)
		return 0
	})
	want := 10 // eight items, two lines
	if d.click(idKeyMore); shown != want {
		t.Errorf("the button's has %d, want %d", shown, want)
	}
	shown = 0
	if onWindow(d, func() { activeMain.contextMenu(0) }); shown != want {
		t.Errorf("the right-click's has %d, want %d", shown, want)
	}
	done()
}
