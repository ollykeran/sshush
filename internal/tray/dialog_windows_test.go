package tray

import (
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/quickunlock/quickunlocktest"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// inputRun is promptInput running, and what it returned once it has.
type inputRun struct {
	*uiThread
	text   string
	button int
	err    error
}

func openInput(t *testing.T, spec inputSpec) (*inputRun, *testDialog) {
	t.Helper()
	r := &inputRun{}
	r.uiThread = onDesktop(t, func() {
		b, button, err := promptInput(0, spec)
		r.text, r.button, r.err = string(b), button, err
	})
	return r, r.dialog()
}

func (r *inputRun) want(text string, button int) {
	r.t.Helper()
	r.wait()
	if r.text != text || r.button != button || r.err != nil {
		r.t.Errorf("got %q, button %d, %v; want %q, button %d", r.text, r.button, r.err, text, button)
	}
}

var unlockSpec = inputSpec{title: "sshush", message: "Enter it.", okLabel: "Unlock", masked: true}

func TestInputOKNeedsText(t *testing.T) {
	r, d := openInput(t, unlockSpec)
	if d.enabled(idOK) {
		t.Error("OK is enabled while the field is empty")
	}
	d.command(idOK) // Enter
	d.stays()
	d.typeText(idEdit, "x")
	if !d.enabled(idOK) {
		t.Error("OK is disabled though something was typed")
	}
	d.erase(idEdit)
	if d.enabled(idOK) {
		t.Error("OK is enabled after the field was cleared")
	}
	d.typeText(idEdit, "hunter2")
	d.click(idOK)
	r.want("hunter2", idOK)
}

func TestInputButtons(t *testing.T) {
	spec := unlockSpec
	spec.extraLabel = "Other"
	for name, tc := range map[string]struct {
		act    func(*testDialog)
		text   string
		button int
	}{
		"ok":     {func(d *testDialog) { d.click(idOK) }, "typed", idOK},
		"enter":  {func(d *testDialog) { d.command(idOK) }, "typed", idOK},
		"cancel": {func(d *testDialog) { d.click(idCancel) }, "", idCancel},
		"esc":    {(*testDialog).escape, "", idCancel},
		"close":  {(*testDialog).close, "", idCancel},
		// What was typed is no answer to another question.
		"extra": {func(d *testDialog) { d.click(idExtra) }, "", idExtra},
	} {
		t.Run(name, func(t *testing.T) {
			r, d := openInput(t, spec)
			d.typeText(idEdit, "typed")
			tc.act(d)
			r.want(tc.text, tc.button)
			if dialog.result != nil {
				t.Error("what was typed is kept")
			}
		})
	}
}

func TestInputShowsItsSpec(t *testing.T) {
	r, d := openInput(t, inputSpec{title: "Rename", message: "New name?", errText: "Taken.", initial: "work", okLabel: "Rename"})
	if title, _ := textOf(d.hwnd); title != "Rename" {
		t.Errorf("title %q", title)
	}
	for id, want := range map[int]string{idMessage: "New name?", idError: "Taken.", idEdit: "work", idOK: "Rename", idCancel: "Cancel"} {
		if got := d.text(id); got != want {
			t.Errorf("control %d says %q, want %q", id, got, want)
		}
	}
	if d.has(idExtra) || d.style(d.item(idEdit))&esPassword != 0 || d.focus() != idEdit || d.defaultID() != idOK {
		t.Errorf("extra %v, focus %d, default %d, style %#x", d.has(idExtra), d.focus(), d.defaultID(), d.style(d.item(idEdit)))
	}
	d.typeText(idEdit, "home") // what was there is selected
	d.click(idOK)
	r.want("home", idOK)
}

func TestInputMasked(t *testing.T) {
	_, d := openInput(t, unlockSpec)
	if d.style(d.item(idEdit))&esPassword == 0 {
		t.Error("a passphrase is shown as it is typed")
	}
	d.escape()
	d.gone()
}

func TestInputWithoutField(t *testing.T) {
	r, d := openInput(t, helloUnlockSpec(quickunlock.Hello))
	if d.has(idEdit) || !d.enabled(idOK) || d.focus() != idOK {
		t.Errorf("field %v, OK enabled %v, focus %d", d.has(idEdit), d.enabled(idOK), d.focus())
	}
	d.click(idOK)
	r.want("", idOK)
}

func TestInputIsUTF8(t *testing.T) {
	for _, s := range []string{"pässwörd", "пароль", "鍵と錠", "a🔑b"} {
		r, d := openInput(t, unlockSpec)
		d.typeText(idEdit, s)
		d.click(idOK)
		r.want(s, idOK)
	}
}

func TestInputLimit(t *testing.T) {
	r, d := openInput(t, unlockSpec)
	d.typeText(idEdit, strings.Repeat("x", maxPassphraseChars+10))
	d.click(idOK)
	r.wait()
	if n := utf8.RuneCountInString(r.text); n != maxPassphraseChars {
		t.Errorf("took %d characters", n)
	}
}

// TestReadPassphraseEmptiesTheField is of the field itself: the dialog is gone
// before a test could look at it.
func TestReadPassphraseEmptiesTheField(t *testing.T) {
	r, d := openInput(t, unlockSpec)
	d.typeText(idEdit, "hunter2")
	if got := readPassphrase(d.item(idEdit)); string(got) != "hunter2" {
		t.Errorf("read %q", got)
	}
	if got := d.text(idEdit); got != "" {
		t.Error("the passphrase is still in the field")
	}
	d.escape()
	r.want("", idCancel)
}

// startUnlock runs promptUnlock for env.
func startUnlock(t *testing.T, env vaultops.Env) (*uiThread, *error) {
	t.Helper()
	tr := &tray{env: env}
	err := new(error)
	return onDesktop(t, func() { *err = tr.promptUnlock() }), err
}

// enter types s into the dialog now open, presses OK and waits for it to close.
func enter(u *uiThread, s string) {
	u.t.Helper()
	d := u.dialog()
	d.typeText(idEdit, s)
	d.click(idOK)
	d.gone()
}

// enterSecret is enter for a field that must hide what is typed.
func enterSecret(u *uiThread, s string) {
	u.t.Helper()
	d := u.dialog()
	if d.style(d.item(idEdit))&esPassword == 0 {
		u.t.Error("the passphrase is shown as it is typed")
	}
	enter(u, s)
}

func wantUnlock(t *testing.T, u *uiThread, v *testVault, got *error, want error, locked bool) {
	t.Helper()
	u.wait()
	if !errors.Is(*got, want) {
		t.Errorf("returned %v, want %v", *got, want)
	}
	if v.agent.Locked() != locked {
		t.Errorf("locked is %v", v.agent.Locked())
	}
}

func TestUnlock(t *testing.T) {
	t.Run("right", func(t *testing.T) {
		v := newVault(t)
		v.lock(t)
		u, err := startUnlock(t, v.env())
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("wrong, then right", func(t *testing.T) {
		v := newVault(t)
		v.lock(t)
		u, err := startUnlock(t, v.env())
		enter(u, "not it at all")
		d := u.dialog()
		if got := d.text(idError); !strings.Contains(got, "Wrong passphrase") || !v.agent.Locked() || d.text(idEdit) != "" {
			t.Errorf("after a wrong one: %q, locked %v", got, v.agent.Locked())
		}
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("cancel", func(t *testing.T) {
		v := newVault(t)
		v.lock(t)
		u, err := startUnlock(t, v.env())
		d := u.dialog()
		d.typeText(idEdit, v.pass)
		d.click(idCancel)
		wantUnlock(t, u, v, err, errCancelled, true)
	})
	t.Run("unlocked meanwhile", func(t *testing.T) {
		v := newVault(t)
		v.lock(t)
		u, err := startUnlock(t, v.env())
		u.dialog()
		if err := v.agent.Unlock([]byte(v.pass)); err != nil {
			t.Fatal(err)
		}
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
}

func TestUnlockOneAtATime(t *testing.T) {
	v := newVault(t)
	v.lock(t)
	tr := &tray{env: v.env()}
	u := onDesktop(t, func() { _ = tr.promptUnlock() })
	d := u.dialog()
	if err := tr.promptUnlock(); !errors.Is(err, errPromptOpen) {
		t.Errorf("a second prompt: %v", err)
	}
	d.escape()
	u.wait()
	again := onDesktop(t, func() { _ = tr.promptUnlock() })
	again.dialog().escape()
	again.wait()
}

func TestUnlockWithRecoveryPhrase(t *testing.T) {
	v := newVault(t)
	phrase, err := vault.GenerateRecoveryMnemonic()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.EnableRecoveryWithPassphrase(v.store, []byte(v.pass), phrase); err != nil {
		t.Fatal(err)
	}
	v.lock(t)
	other, err := vault.GenerateRecoveryMnemonic()
	if err != nil {
		t.Fatal(err)
	}
	u, got := startUnlock(t, v.env())
	d := u.dialog()
	d.click(idExtra)
	d.gone()
	enter(u, string(other))
	if s := u.dialog().text(idError); !strings.Contains(s, "does not unlock") || !v.agent.Locked() {
		t.Errorf("after another vault's: %q, locked %v", s, v.agent.Locked())
	}
	enter(u, "  "+strings.ToUpper(strings.ReplaceAll(string(phrase), " ", "   ")))
	wantUnlock(t, u, v, got, nil, false)

	v.lock(t)
	u, got = startUnlock(t, v.env())
	d = u.dialog()
	d.click(idExtra)
	d.gone()
	u.dialog().escape()
	wantUnlock(t, u, v, got, errCancelled, true)
}

// helloVault is a locked vault with quick unlock on, and its device.
func helloVault(t *testing.T) (*testVault, vaultops.Env, *quickunlocktest.Device) {
	t.Helper()
	v, device := newVault(t), quickunlocktest.New()
	env := v.env()
	env.Device = device
	if err := vaultops.EnableHello(env, vault.Credential{Passphrase: []byte(v.pass)}, quickunlock.Hello); err != nil {
		t.Fatal(err)
	}
	v.lock(t)
	return v, env, device
}

func TestUnlockWithHello(t *testing.T) {
	press := func(u *uiThread, id int) {
		u.t.Helper()
		d := u.dialog()
		if d.has(idEdit) {
			u.t.Fatalf("not the Hello dialog: %s", d.describe())
		}
		d.click(id)
		d.gone()
	}
	t.Run("verified", func(t *testing.T) {
		v, env, _ := helloVault(t)
		u, err := startUnlock(t, env)
		press(u, idOK)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("cancel", func(t *testing.T) {
		v, env, device := helloVault(t)
		before := device.Asked
		u, err := startUnlock(t, env)
		press(u, idCancel)
		wantUnlock(t, u, v, err, errCancelled, true)
		if device.Asked != before {
			t.Error("the device asked all the same")
		}
	})
	t.Run("passphrase instead", func(t *testing.T) {
		v, env, _ := helloVault(t)
		u, err := startUnlock(t, env)
		press(u, idExtra)
		if s := u.dialog().text(idError); s != "" {
			t.Errorf("an error though nothing failed: %q", s)
		}
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("fails, then verified", func(t *testing.T) {
		v, env, device := helloVault(t)
		device.Fail = errors.New("the finger was not recognised")
		u, err := startUnlock(t, env)
		press(u, idOK)
		if s := u.dialog().text(idError); !strings.Contains(s, "not recognised") || !v.agent.Locked() {
			t.Errorf("after it failed: %q, locked %v", s, v.agent.Locked())
		}
		device.Fail = nil
		press(u, idOK)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("gone", func(t *testing.T) {
		v, env, device := helloVault(t)
		device.Fail = quickunlock.ErrUnavailable
		u, err := startUnlock(t, env)
		press(u, idOK)
		if s := u.dialog().text(idError); s == "" {
			t.Error("the passphrase is asked for without saying why")
		}
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("stale", func(t *testing.T) {
		_, old, _ := helloVault(t)
		v := newVault(t)
		v.lock(t)
		env := v.env()
		env.HelloFile, env.Device = old.HelloFile, old.Device
		u, err := startUnlock(t, env)
		// Known to be stale, so it is not offered.
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
	t.Run("goes stale while asked", func(t *testing.T) {
		v, env, _ := helloVault(t)
		u, err := startUnlock(t, env)
		d := u.dialog()
		_, other, _ := helloVault(t)
		b, readErr := os.ReadFile(other.HelloFile)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if err := os.WriteFile(env.HelloFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
		d.click(idOK)
		d.gone()
		if s := u.dialog().text(idError); s == "" {
			t.Error("the passphrase is asked for without saying why")
		}
		enterSecret(u, v.pass)
		wantUnlock(t, u, v, err, nil, false)
	})
}

func TestAskNewPassphrase(t *testing.T) {
	const good = "correct horse"
	start := func(t *testing.T) (*uiThread, *string, *error) {
		t.Helper()
		pass, err := new(string), new(error)
		return onDesktop(t, func() {
			var b []byte
			b, *err = askNewPassphrase(0)
			*pass = string(b)
		}), pass, err
	}
	problem := func(u *uiThread, want string) {
		u.t.Helper()
		if s := u.dialog().text(idError); !strings.Contains(s, want) {
			u.t.Errorf("says %q, want %q", s, want)
		}
	}
	want := func(t *testing.T, u *uiThread, pass *string, err *error, wantPass string, wantErr error) {
		t.Helper()
		u.wait()
		if *pass != wantPass || !errors.Is(*err, wantErr) {
			t.Errorf("returned %q, %v", *pass, *err)
		}
	}
	t.Run("short, mismatch, match", func(t *testing.T) {
		u, pass, err := start(t)
		enter(u, "short")
		problem(u, "at least 8")
		enterSecret(u, good)
		enterSecret(u, good+"!")
		problem(u, "did not match")
		enterSecret(u, good)
		enterSecret(u, good)
		want(t, u, pass, err, good, nil)
	})
	t.Run("cancel the first", func(t *testing.T) {
		u, pass, err := start(t)
		u.dialog().escape()
		want(t, u, pass, err, "", errCancelled)
	})
	t.Run("cancel the second", func(t *testing.T) {
		u, pass, err := start(t)
		enterSecret(u, good)
		u.dialog().escape()
		want(t, u, pass, err, "", errCancelled)
	})
}
