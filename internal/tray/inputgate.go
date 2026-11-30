package tray

import "strings"

// Window messages and keys the gate looks at.
const (
	msgKeyDown     = 0x0100
	msgKeyUp       = 0x0101
	msgChar        = 0x0102
	msgSysKeyDown  = 0x0104
	msgSysChar     = 0x0106
	msgLButtonDown = 0x0201
	msgLButtonUp   = 0x0202
	msgLButtonDbl  = 0x0203
	keyReturn      = 0x0D
	keySpace       = 0x20
)

// inputMsg is a message as the dialog's thread takes it off its queue.
type inputMsg struct {
	msg    uint32
	wParam uintptr
	user   bool   // it comes from a device
	target uint16 // the Allow button it is for, if any
}

// inputGate works out which Allow button of the approval dialog the user's
// input presses. It must be told of each message as it is taken off the queue,
// as Windows tells where input came from only then: not by the time the button
// sends WM_COMMAND, and never for a WM_CHAR.
type inputGate struct {
	pressed uint16  // the button a click or the space bar went down on
	key     uintptr // the letter key last pressed
	armed   uint16  // the button the message being handled presses
}

// see takes the next message. mnemonic is the Allow button a letter presses.
func (g *inputGate) see(m inputMsg, mnemonic func(letter uintptr) uint16) {
	g.armed = 0
	switch m.msg {
	case msgLButtonDown, msgLButtonDbl:
		g.pressed = 0
		if m.user {
			g.pressed = m.target
		}
	case msgLButtonUp:
		g.release(m)
	case msgKeyDown, msgSysKeyDown:
		g.key, g.pressed = 0, 0
		if !m.user {
			return
		}
		switch {
		case m.wParam >= 'A' && m.wParam <= 'Z': // also that key's code
			g.key = m.wParam
		case m.msg == msgKeyDown && m.wParam == keyReturn:
			g.armed = m.target
		case m.msg == msgKeyDown && m.wParam == keySpace:
			g.pressed = m.target
		}
	case msgKeyUp:
		if m.wParam == keySpace {
			g.release(m)
		}
	case msgChar, msgSysChar:
		letter := m.wParam
		if letter >= 'a' && letter <= 'z' {
			letter -= 'a' - 'A'
		}
		if g.key != 0 && letter == g.key {
			g.armed = mnemonic(letter)
		}
		g.key = 0
	}
}

func (g *inputGate) release(m inputMsg) {
	if m.user && m.target == g.pressed {
		g.armed = m.target
	}
	g.pressed = 0
}

// take reports whether the message being handled presses the button id, once.
func (g *inputGate) take(id uint16) bool {
	ok := id != 0 && g.armed == id
	g.armed = 0
	return ok
}

// mnemonicOf is the letter after the & in a button's label, in upper case.
func mnemonicOf(label string) uintptr {
	_, after, found := strings.Cut(label, "&")
	if !found || after == "" {
		return 0
	}
	return uintptr(strings.ToUpper(after[:1])[0])
}
