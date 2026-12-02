package tray

import (
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// Quick unlock on the Vault page: what it says of it is worked out here from
// a MainState, so it is tested on every OS.

// HelloView is the Vault page's quick unlock settings.
type HelloView struct {
	// Hello and SignIn are the two check boxes. At most one is on.
	Hello, SignIn bool
	// CanHello and CanSignIn report whether they can be changed.
	CanHello, CanSignIn bool
	// Label names the first box, which is for a TPM key where there is no
	// Windows Hello; Caption is the line under the two.
	Label, Caption string
}

const helloLabel = "Unlock with Windows Hello"

// helloOf works out HelloView for s.
func helloOf(s MainState) HelloView {
	v := HelloView{
		Hello:  s.Hello.Asks(),
		SignIn: s.Hello.On(quickunlock.SignIn),
		Label:  helloLabel,
	}
	if v.Hello && s.Hello.Method == quickunlock.TPM || !v.Hello && s.HelloMethod == quickunlock.TPM {
		v.Label = "Unlock with a TPM PIN"
	}
	// The running vault agent does the wrapping, so turning either on needs
	// one. Turning off does not.
	canTurnOn := s.isVault()
	v.CanHello = v.Hello || canTurnOn && s.HelloMethod != ""
	v.CanSignIn = v.SignIn || canTurnOn
	switch {
	case s.Hello.Err != nil:
		v.Caption = "What was set up cannot be read. Turn it on again."
	case s.Hello.Stale:
		v.Caption = "Set up for the vault as it was. Turn it on again."
	case v.SignIn:
		v.Caption = "Any program you run can use the keys, as with Windows' ssh-agent."
	case v.Hello:
		v.Caption = "On this PC only. The passphrase still works."
	case !s.isVault():
		v.Caption = "Available while the agent serves the vault."
	case s.HelloMethod == "":
		v.Caption = "Windows Hello is not set up on this PC."
	default:
		v.Caption = "The passphrase always works too."
	}
	return v
}

// signInQuestion is asked before the vault is made to unlock by itself.
const signInQuestion = "Unlock the vault automatically whenever the agent starts?\n\n" +
	"Nothing is asked of you then, so any program you run can use your keys while you are signed in. " +
	"It is as secure as Windows' own ssh-agent, and less so than Windows Hello or the passphrase."

// helloOffNote is the status line's mention of quick unlock having been turned
// off along with the secret it was of, or "".
func helloOffNote(m quickunlock.Method) string {
	if m == "" {
		return ""
	}
	return " Quick unlock is off: turn it on again on the Vault tab."
}

// helloAgainQuestion offers to set quick unlock up again for the vault as it
// now is.
func helloAgainQuestion(m quickunlock.Method) string {
	return "The vault unlocked by " + m.String() + ", and that was set up for it as it was. Set it up again?"
}

// helloUnlockSpec is the unlock dialog that offers method first.
func helloUnlockSpec(m quickunlock.Method) inputSpec {
	spec := inputSpec{
		title:      "Unlock vault",
		message:    "Unlock the vault to use its keys.",
		okLabel:    "Windows &Hello",
		extraLabel: "Use &passphrase…",
		noField:    true,
	}
	if m == quickunlock.TPM {
		spec.okLabel = "&TPM PIN"
	}
	return spec
}

// helloFallback reports whether, after quick unlock failed with err, only the
// passphrase is left to ask for, rather than offering it again.
func helloFallback(err error) bool {
	switch vaultops.CodeOf(err) {
	case vaultops.CodeHelloStale, vaultops.CodeHelloOff, vaultops.CodeHelloUnavailable, vaultops.CodeAgentTooOld:
		return true
	}
	return false
}
