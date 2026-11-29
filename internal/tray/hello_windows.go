package tray

import (
	"errors"

	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	"golang.org/x/sys/windows"
)

// unlockHello unlocks the vault by quick unlock, if that is on. passphrase
// reports that it is the passphrase's turn, and why is what to tell the user
// about that, or "".
func (t *tray) unlockHello() (passphrase bool, why string, err error) {
	env := t.environment()
	s := vaultops.Hello(env)
	switch {
	case s.On(quickunlock.SignIn):
		// Nothing to ask: only to do, after it was locked by hand.
		err := vaultops.UnlockHello(env)
		if err == nil || vaultops.CodeOf(err) == vaultops.CodeNotLocked {
			return false, "", nil
		}
		return true, oneLine(err.Error()), nil
	case !s.Asks():
		return true, "", nil
	}
	spec := helloUnlockSpec(s.Method)
	for {
		_, button, err := promptInput(mainWindowHwnd.Load(), spec)
		if err != nil {
			return false, "", err
		}
		switch button {
		case idExtra:
			return true, "", nil
		case idOK:
		default:
			return false, "", errCancelled
		}
		err = vaultops.UnlockHello(env)
		switch {
		case err == nil, vaultops.CodeOf(err) == vaultops.CodeNotLocked:
			return false, "", nil
		case helloFallback(err):
			return true, oneLine(err.Error()), nil
		case vaultops.CodeOf(err) != vaultops.CodeHelloFailed:
			return false, "", err
		}
		spec.errText = oneLine(err.Error())
	}
}

// helloToggled turns quick unlock by the check box id on or off.
func (w *mainWindow) helloToggled(id uint16) {
	v := helloOf(w.state)
	on, can, method := v.Hello, v.CanHello, w.state.HelloMethod
	if id == idVaultSignIn {
		on, can, method = v.SignIn, v.CanSignIn, quickunlock.SignIn
	}
	if w.busy || !can {
		w.showHello()
		return
	}
	hwnd, t := w.hwnd, w.t
	if on {
		w.run("Turning off quick unlock…", func() opResult {
			_, err := vaultops.DisableHello(t.environment())
			return done("The vault now unlocks only with its passphrase or recovery phrase.", err)
		})
		return
	}
	if method == quickunlock.SignIn && messageBoxOwned(hwnd, signInQuestion, mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		w.showHello()
		return
	}
	w.run("Setting up quick unlock…", func() opResult {
		err := withCredential(hwnd, "Quick unlock", func(cred vault.Credential) error {
			return vaultops.EnableHello(t.environment(), cred, method)
		})
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		return done(enabledStatus(method), err)
	})
}

func enabledStatus(m quickunlock.Method) string {
	switch m {
	case quickunlock.SignIn:
		return "The vault now unlocks by itself when the agent starts."
	case quickunlock.TPM:
		return "The vault now unlocks with the PIN you chose."
	}
	return "The vault now unlocks with Windows Hello."
}

// helloAgain offers to set up again quick unlock by m, which was turned off
// along with the vault's old secret, and returns what to add to the status.
func (w *mainWindow) helloAgain(m quickunlock.Method, pass []byte) string {
	if m == "" {
		return ""
	}
	if messageBoxOwned(w.hwnd, helloAgainQuestion(m), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return helloOffNote(m)
	}
	if err := vaultops.EnableHello(w.t.environment(), vault.Credential{Passphrase: pass}, m); err != nil {
		return " Quick unlock is off: " + oneLine(err.Error()) + "."
	}
	return " " + enabledStatus(m)
}

// showHello puts how quick unlock stands into the Vault page's settings.
func (w *mainWindow) showHello() {
	v := helloOf(w.state)
	setText(control(w.hwnd, idVaultHello), v.Label)
	procSendMessageW.Call(control(w.hwnd, idVaultHello), bmSetCheck, boolArg(v.Hello), 0)
	procSendMessageW.Call(control(w.hwnd, idVaultSignIn), bmSetCheck, boolArg(v.SignIn), 0)
	procEnableWindow.Call(control(w.hwnd, idVaultHello), boolArg(v.CanHello && !w.busy))
	procEnableWindow.Call(control(w.hwnd, idVaultSignIn), boolArg(v.CanSignIn && !w.busy))
	setText(control(w.hwnd, idVaultHelloCaption), v.Caption)
}
