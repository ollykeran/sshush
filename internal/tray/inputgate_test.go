package tray

import "testing"

func TestInputGate(t *testing.T) {
	const once, timed = uint16(idApproveOnce), uint16(idApproveTimed)
	down := inputMsg{msgLButtonDown, 1, true, once}
	up := inputMsg{msgLButtonUp, 0, true, once}
	key := func(msg uint32, k uintptr, user bool) inputMsg { return inputMsg{msg, k, user, once} }
	for name, c := range map[string]struct {
		msgs []inputMsg
		want bool
	}{
		"nothing":              {nil, false},
		"click":                {[]inputMsg{down, up}, true},
		"double click":         {[]inputMsg{{msgLButtonDbl, 1, true, once}, up}, true},
		"moved during click":   {[]inputMsg{down, {0x0200, 1, true, once}, up}, true},
		"not from a device":    {[]inputMsg{{msgLButtonDown, 1, false, once}, {msgLButtonUp, 0, false, once}}, false},
		"injected press":       {[]inputMsg{{msgLButtonDown, 1, false, once}, up}, false},
		"injected release":     {[]inputMsg{down, {msgLButtonUp, 0, false, once}}, false},
		"release alone":        {[]inputMsg{up}, false},
		"let go of elsewhere":  {[]inputMsg{down, {msgLButtonUp, 0, true, 0}}, false},
		"another button":       {[]inputMsg{{msgLButtonDown, 1, true, timed}, {msgLButtonUp, 0, true, timed}}, false},
		"a posted BM_CLICK":    {[]inputMsg{down, up, {0x00F5, 0, false, once}}, false},
		"a posted WM_COMMAND":  {[]inputMsg{down, up, {0x0111, uintptr(once), false, 0}}, false},
		"space":                {[]inputMsg{key(msgKeyDown, keySpace, true), key(msgChar, keySpace, false), key(msgKeyUp, keySpace, true)}, true},
		"injected space":       {[]inputMsg{key(msgKeyDown, keySpace, false), key(msgKeyUp, keySpace, false)}, false},
		"enter":                {[]inputMsg{key(msgKeyDown, keyReturn, true)}, true},
		"injected enter":       {[]inputMsg{key(msgKeyDown, keyReturn, false)}, false},
		"enter on Deny":        {[]inputMsg{{msgKeyDown, keyReturn, true, 0}}, false},
		"letter":               {[]inputMsg{key(msgKeyDown, 'A', true), key(msgChar, 'a', false)}, true},
		"Alt and letter":       {[]inputMsg{key(msgSysKeyDown, 0x12, true), key(msgSysKeyDown, 'A', true), key(msgSysChar, 'a', false)}, true},
		"posted letter":        {[]inputMsg{key(msgChar, 'a', false)}, false},
		"injected letter":      {[]inputMsg{key(msgSysKeyDown, 'A', false), key(msgSysChar, 'a', false)}, false},
		"another letter's key": {[]inputMsg{key(msgKeyDown, 'X', true), key(msgChar, 'a', false)}, false},
		"letter posted again":  {[]inputMsg{key(msgKeyDown, 'A', true), key(msgChar, 'a', false), key(msgChar, 'a', false)}, false},
	} {
		var g inputGate
		for _, m := range c.msgs {
			g.see(m, func(l uintptr) uint16 {
				if l == mnemonicOf("&Allow once") {
					return once
				}
				return 0
			})
		}
		if got := g.take(once); got != c.want {
			t.Errorf("%s: taken = %v, want %v", name, got, c.want)
		}
		if g.take(once) {
			t.Errorf("%s: taken twice", name)
		}
	}
}

func TestMnemonicOf(t *testing.T) {
	for label, want := range map[string]uintptr{"Allow &once": 'O', "&Allow once": 'A', "Allow 15 &min": 'M', "Allow": 0, "Allow&": 0} {
		if got := mnemonicOf(label); got != want {
			t.Errorf("%q: %d, want %d", label, got, want)
		}
	}
}
