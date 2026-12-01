package tray

import "testing"

// Stop and Restart ask first when keys go with the agent, and No does nothing.
func TestStopAsks(t *testing.T) {
	asked := 0
	stub(t, &osMessageBox, func(_ uintptr, _ string, flags uint32) int {
		if asked++; flags&mbDefButton2 == 0 {
			t.Error("No is not the default")
		}
		return idNo
	})
	d, done := openTabs(t)
	idle(d)
	s := memoryKeys(t)
	for i, do := range []func(){activeMain.startOrStop, activeMain.restart} {
		onWindow(d, func() { activeMain.state = s; do() })
		if asked != i+1 || activeMain.busy {
			t.Errorf("%d: asked %d times, busy %v", i, asked, activeMain.busy)
		}
	}
	s.Keys = s.Keys[:2]
	onWindow(d, func() {
		activeMain.state = s
		if !activeMain.mayStop(false) || asked != 2 {
			t.Error("asked with nothing to lose")
		}
	})
	done()
}

func TestImportAsksToReplace(t *testing.T) {
	if importFlags(true)&mbDefButton2 == 0 {
		t.Error("Enter replaces a vault")
	}
	if importFlags(false)&mbDefButton2 != 0 {
		t.Error("with no vault, No is the default")
	}
}

// The Notify box says when the settings make its mark mean nothing.
func TestNotifyBoxSaysWhy(t *testing.T) {
	t.Cleanup(func() { saveSetting(notifyPolicyValue, nil) })
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, _, done := openKeys(t)
	for _, p := range []NotifyPolicy{{}, {On: true}, {On: true, MarkedOnly: true}} {
		onWindow(d, func() { activeMain.t.setNotifyPolicy(p); activeMain.updateButtons() })
		if got, want := d.text(idKeyNotify), notifyLabel(p); got != want {
			t.Errorf("%+v: says %q, want %q", p, got, want)
		}
	}
	done()
}
