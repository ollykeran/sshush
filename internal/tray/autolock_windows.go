package tray

import (
	"unsafe"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// lockPolicyValue is the registry value the policy was kept in while it was
// the tray that locked the vault.
const lockPolicyValue = "LockPolicy"

// migrateAutoLock moves the registry's auto-lock settings to the config, once.
// An agent from before it locked by itself goes on without until it restarts:
// the window says so.
func (t *tray) migrateAutoLock() {
	stored := loadSetting(lockPolicyValue)
	if stored == nil {
		return
	}
	cfg, apply, done, err := migrateLockPolicy(stored, runtime.ConfigPathDefault())
	if err != nil || !done {
		return
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue(lockPolicyValue)
		k.Close()
	}
	if !apply {
		return
	}
	if ok, err := applyLockPolicy(t.environment().SocketPath, cfg); !ok || err != nil {
		t.lockNeedsRestart.Store(true)
	}
}

// initAutoLock fills the Vault page's drop-down of idle times.
func (w *mainWindow) initAutoLock() {
	setText(control(w.hwnd, idAutoLockTitle), "Auto-lock")
	combo := control(w.hwnd, idAutoLockIdle)
	for _, m := range idleChoices {
		text, _ := windows.UTF16PtrFromString(idleLabel(m))
		procSendMessageW.Call(combo, cbAddString, 0, uintptr(unsafe.Pointer(text)))
	}
	w.showAutoLock()
}

// showAutoLock puts what the config says into the Vault page's settings.
func (w *mainWindow) showAutoLock() {
	p, _, _ := config.ReadLock(runtime.ConfigPathDefault())
	procSendMessageW.Call(control(w.hwnd, idAutoLockSession), bmSetCheck, boolArg(p.OnSessionLock), 0)
	procSendMessageW.Call(control(w.hwnd, idAutoLockSleep), bmSetCheck, boolArg(p.OnSleep), 0)
	procSendMessageW.Call(control(w.hwnd, idAutoLockIdle), cbSetCurSel, uintptr(idleIndex(p.IdleMinutes)), 0)
}

// autoLockChanged takes the policy from the Vault page's settings.
func (w *mainWindow) autoLockChanged() {
	path := runtime.ConfigPathDefault()
	old, _, err := config.ReadLock(path)
	idle, _, _ := procSendMessageW.Call(control(w.hwnd, idAutoLockIdle), cbGetCurSel, 0, 0)
	p := withLockChoices(old, w.checked(idAutoLockSession), w.checked(idAutoLockSleep), int(int32(idle)))
	if err == nil {
		err = config.WriteLockToPath(path, p)
	}
	if err != nil {
		w.showAutoLock() // as it still is
		w.setStatus("Could not change when the vault locks: "+oneLine(err.Error()), true)
		return
	}
	applied, err := applyLockPolicy(w.t.environment().SocketPath, p)
	switch {
	case err != nil:
		w.restartPending = true
		w.setStatus("Saved, but the agent did not take it: "+oneLine(describeLine(err))+". It applies when the agent restarts.", true)
	case !applied && w.state.Reachable:
		w.restartPending = true
		w.setStatus(autoLockStatus(p)+" The agent is an older one: restart it for this to apply.", false)
	default:
		w.setStatus(autoLockStatus(p), false)
	}
}

// checked reports whether the check box id is ticked.
func (w *mainWindow) checked(id int) bool {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, id), bmGetCheck, 0, 0)
	return r == 1
}
