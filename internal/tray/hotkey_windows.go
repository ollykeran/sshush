package tray

import (
	"errors"
	goruntime "runtime"
	"unsafe"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/vaultops"
	"golang.org/x/sys/windows"
)

var (
	procRegisterHotKey     = user32.NewProc("RegisterHotKey")
	procUnregisterHotKey   = user32.NewProc("UnregisterHotKey")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procPeekMessageW       = user32.NewProc("PeekMessageW")
	procPostThreadMessageW = user32.NewProc("PostThreadMessageW")
)

const (
	wmHotkey        = 0x0312
	wmHotkeysChange = wmApp + 20 // take the next of hotkeys.requests
	modNoRepeat     = 0x4000
	hotkeyLockID    = 1
	hotkeyUnlockID  = 2
)

// threadMsg is MSG.
type threadMsg struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
	time           uint32
	pt             [2]int32
	_              uint32
}

// hotkeyRequest is the hotkeys to have from now on.
type hotkeyRequest struct {
	lock, unlock string
	failed       chan []string // those that cannot be had
}

// hotkeys is the thread Windows tells of the hotkeys.
type hotkeys struct {
	thread   uint32
	requests chan hotkeyRequest
}

// startHotkeys starts the thread. It is ready once this returns.
func (t *tray) startHotkeys() {
	t.hotkeys.requests = make(chan hotkeyRequest, 1)
	ready := make(chan struct{})
	go func() {
		goruntime.LockOSThread()
		var msg threadMsg
		// Has Windows give the thread a message queue.
		procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, wmHotkey, wmHotkey, 0)
		t.hotkeys.thread = windows.GetCurrentThreadId()
		close(ready)
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			switch {
			case msg.message == wmHotkeysChange:
				req := <-t.hotkeys.requests
				req.failed <- registerHotkeys(req.lock, req.unlock)
			case msg.message == wmHotkey && msg.wParam == hotkeyLockID:
				go t.lockNow()
			case msg.message == wmHotkey && msg.wParam == hotkeyUnlockID:
				go t.unlockNow()
			}
		}
	}()
	<-ready
}

// registerHotkeys has Windows tell this thread of these hotkeys alone, and
// returns those it will not.
func registerHotkeys(lock, unlock string) (failed []string) {
	procUnregisterHotKey.Call(0, hotkeyLockID)
	procUnregisterHotKey.Call(0, hotkeyUnlockID)
	register := func(id uintptr, hotkey string) {
		if hotkey == "" {
			return
		}
		mods, vk, err := hotkeyCode(hotkey)
		if err == nil {
			if r, _, _ := procRegisterHotKey.Call(0, id, uintptr(mods|modNoRepeat), uintptr(vk)); r != 0 {
				return
			}
		}
		failed = append(failed, hotkeyLabel(hotkey))
	}
	register(hotkeyLockID, lock)
	register(hotkeyUnlockID, unlock)
	return failed
}

// setHotkeys changes the hotkeys to c's, and returns those that cannot be had.
func (t *tray) setHotkeys(c config.TrayConfig) []string {
	if t.hotkeys.requests == nil {
		return nil // nothing takes them
	}
	req := hotkeyRequest{c.HotkeyLock, c.HotkeyUnlock, make(chan []string, 1)}
	t.hotkeys.requests <- req
	procPostThreadMessageW.Call(uintptr(t.hotkeys.thread), wmHotkeysChange, 0, 0)
	return <-req.failed
}

// lockNow locks the vault, for the hotkey and the menu, and says so.
func (t *tray) lockNow() {
	s := Probe(t.environment().SocketPath)
	switch {
	case s.Err != nil:
		showToast("The agent is not running.")
		return
	case s.Backend.Mode != "vault":
		showToast("The agent does not serve a vault, so there is nothing to lock.")
		return
	case s.Backend.VaultLocked:
		showToast("The vault is locked already.")
		return
	}
	err := vaultops.Lock(t.environment())
	t.refresh()
	if err != nil {
		showToast("Could not lock the vault: " + oneLine(describeLine(err)))
		return
	}
	showToast("Locked the vault.")
}

// unlockNow asks for what unlocks the vault, for the hotkey and the menu.
func (t *tray) unlockNow() {
	s := Probe(t.environment().SocketPath)
	switch {
	case s.Err != nil:
		showToast("The agent is not running.")
		return
	case s.Backend.Mode != "vault" || !s.Backend.VaultLocked:
		showToast("There is nothing to unlock.")
		return
	}
	err := t.promptUnlock()
	t.refresh()
	if err != nil && !errors.Is(err, errCancelled) && !errors.Is(err, errPromptOpen) {
		showError(oneLine(describeLine(err)))
	}
}
