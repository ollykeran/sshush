package tray

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// runAudit audits the keys, and keeps what it finds. While the vault is locked
// what was found last stays.
func (t *tray) runAudit() ([]hygiene.Finding, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	found, err := hygiene.Run(t.environment(), *cfg, hygiene.DefaultLimits)
	if err != nil {
		return nil, err
	}
	t.audited.Store(&found)
	return found, nil
}

// auditNow is runAudit for nobody in particular: it reminds of what has come
// due, and returns how much is bad.
func (t *tray) auditNow(r *reminder) int {
	found, err := t.runAudit()
	if err != nil {
		return 0
	}
	for _, text := range r.texts(found, time.Now()) {
		showToast(text)
	}
	return hygiene.Count(found, hygiene.Bad)
}

func (t *tray) lastAudit() []hygiene.Finding {
	if f := t.audited.Load(); f != nil {
		return *f
	}
	return nil
}

// audit shows what the audit finds.
func (w *mainWindow) audit() {
	t := w.t
	w.run("Looking at the keys…", func() opResult {
		found, err := t.runAudit()
		if err != nil {
			return opResult{err: err}
		}
		flags := uint32(windows.MB_ICONINFORMATION)
		if hygiene.Count(found, hygiene.Bad) > 0 {
			flags = windows.MB_ICONWARNING
		}
		return opResult{status: "Audited the keys.", report: auditReport(found), reportFlags: flags}
	})
}

// askDetail asks for one of the selected key's details, and saves it.
func (w *mainWindow) askDetail(title, message, initial string, edit func(string) agent.KeyMetaEdit) {
	sel := w.selected()
	if w.busy || !keyWork(w.state, sel).Details {
		return
	}
	id, hwnd, socketPath := *sel, w.hwnd, w.t.environment().SocketPath
	w.run("Changing the key's details…", func() opResult {
		spec := inputSpec{title: title, message: message, initial: initial, okLabel: "Save"}
		for {
			b, button, err := promptInput(hwnd, spec)
			if err != nil {
				return opResult{err: err}
			}
			if button != idOK {
				return opResult{}
			}
			e := edit(strings.TrimSpace(string(b)))
			if err := e.Check(); err != nil {
				spec.initial, spec.errText = string(b), upperFirstRune(err.Error())+"."
				continue
			}
			return done("Changed the details of "+identityName(id)+".", editMeta(socketPath, id.Fingerprint, e))
		}
	})
}

func editMeta(socketPath, fp string, e agent.KeyMetaEdit) error {
	s, err := agent.Open(socketPath)
	if err != nil {
		return errors.New("the agent is not running")
	}
	defer s.Close()
	err = s.EditKeyMeta(fp, e)
	if errors.Is(err, agent.ErrOtherVault) {
		return errors.New("the vault's passphrase was changed on another PC: lock the vault, and unlock it with the new one")
	}
	return err
}

func (w *mainWindow) editTags() {
	m := metaOf(w.state, w.selected())
	w.askDetail("Tags", "Words to find the key by, with spaces between them.", strings.Join(m.Tags, " "), func(s string) agent.KeyMetaEdit {
		tags := parseTags(s)
		return agent.KeyMetaEdit{Tags: &tags}
	})
}

func (w *mainWindow) editNotes() {
	m := metaOf(w.state, w.selected())
	w.askDetail("Notes", "Notes on the key. They are kept unencrypted: write no secrets in them.", strings.Join(strings.Fields(m.Notes), " "),
		func(s string) agent.KeyMetaEdit { return agent.KeyMetaEdit{Notes: &s} })
}

func (w *mainWindow) editExpires() {
	m := metaOf(w.state, w.selected())
	w.askDetail("Expiry reminder", "The date to be reminded to replace the key on, such as 2027-06-30. Leave it empty for none. Nothing happens to the key then.", m.ExpiresOn,
		func(s string) agent.KeyMetaEdit { return agent.KeyMetaEdit{ExpiresOn: &s} })
}

// rotate replaces the selected key, then offers to let the new one in to the
// hosts the old one is for, and to add it to GitHub.
func (w *mainWindow) rotate() {
	sel := w.selected()
	if w.busy || !keyWork(w.state, sel).Rotate {
		return
	}
	id, hwnd, env, hosts := *sel, w.hwnd, w.t.environment(), w.state.Hosts[sel.Fingerprint]
	if messageBoxOwned(hwnd, rotateQuestion(id), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return
	}
	w.run("Replacing "+identityName(id)+"…", func() opResult {
		res, err := vaultops.Rotate(env, id.Fingerprint, vaultops.RotateOptions{})
		if err != nil {
			return opResult{err: err}
		}
		if hosts.FromConfig {
			// A rule of the config's is for one key; the vault's were copied.
			cfg, err := LoadConfig()
			if err == nil {
				_, err = SetHosts(env.SocketPath, *cfg, res.New.Fingerprint, hosts.Hosts)
			}
			if err != nil {
				return opResult{err: fmt.Errorf("made the new key, but not the config's rule for it: %w", err)}
			}
		}
		view := vaultops.IdentityView{Fingerprint: res.New.Fingerprint, Comment: res.New.Comment, KeyType: res.New.KeyType, PublicKey: res.New.PublicKey}
		status := "Made " + identityName(view) + ". The old key is to be removed on " + res.RetireOn + "."
		if targets := copyid.Deployable(hosts.Hosts); len(targets) > 0 &&
			messageBoxOwned(hwnd, "Let the new key in to these servers?\n\n"+strings.Join(targets, "\n")+"\n\nA window opens for each, to sign in to it.", mbYesNo|windows.MB_ICONQUESTION) == idYes {
			sys := doctor.Local(runtime.ConfigPathDefault())
			for _, t := range targets {
				if err := sys.Console(false, "copy-id", "-i", view.Fingerprint, t); err != nil {
					return opResult{err: fmt.Errorf("made the new key, but could not let it in to %s: %w", t, err)}
				}
			}
		}
		if agent.HostMatches(hosts.Hosts, "github.com") &&
			messageBoxOwned(hwnd, "Add the new key to your GitHub account, to sign in with?", mbYesNo|windows.MB_ICONQUESTION) == idYes {
			pub, err := ssh.ParsePublicKey(view.PublicKey)
			if err != nil {
				return opResult{err: err}
			}
			if r := giveToSite(forge.GitHub, view, pub, false); r.err != nil {
				return r
			}
		}
		return opResult{status: status}
	})
}

// finishRotation removes the selected key, which was replaced, from servers
// and the vault. 'sshush rotate --finish' does, in a window of its own.
func (w *mainWindow) finishRotation() {
	sel := w.selected()
	if w.busy || !keyWork(w.state, sel).Finish {
		return
	}
	if err := doctor.Local(runtime.ConfigPathDefault()).Console(false, "rotate", "--finish", sel.Fingerprint); err != nil {
		w.setStatus("Could not open a window: "+oneLine(err.Error()), true)
		return
	}
	w.setStatus("Removing "+identityName(*sel)+" goes on in the window that opened.", false)
}

// offerMerge asks about conflict copies of the vault, once for each.
func (w *mainWindow) offerMerge() {
	var fresh []string
	for _, p := range w.state.Conflicts {
		if !slices.Contains(w.mergeAsked, p) {
			fresh = append(fresh, p)
		}
	}
	if len(fresh) == 0 || w.busy || w.wizardDue || w.state.isVault() && w.state.Backend.VaultLocked {
		return
	}
	w.mergeAsked = append(w.mergeAsked, fresh...)
	if messageBoxOwned(w.hwnd, mergeQuestion(fresh), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return
	}
	env := w.t.environment()
	w.run("Merging…", func() opResult {
		for _, p := range fresh {
			if _, err := vaultops.Merge(env, p); err != nil {
				return opResult{err: err}
			}
		}
		return opResult{status: "Merged " + plural(len(fresh), "file") + " into the vault."}
	})
}

// fillProfiles puts the profiles in the header's list, when there are any.
func (w *mainWindow) fillProfiles() {
	combo := control(w.hwnd, idMainProfile)
	if !slices.Equal(w.profilesShown, w.state.Profiles) {
		w.profilesShown = slices.Clone(w.state.Profiles)
		procSendMessageW.Call(combo, cbResetContent, 0, 0)
		for _, name := range w.profilesShown {
			p, _ := windows.UTF16PtrFromString(profileLabel(name))
			procSendMessageW.Call(combo, cbAddString, 0, uintptr(unsafe.Pointer(p)))
		}
	}
	procSendMessageW.Call(combo, cbSetCurSel, uintptr(w.state.profileIndex()), 0)
}

// profileSelected has the agent serve the profile chosen in the header.
func (w *mainWindow) profileSelected() {
	combo := control(w.hwnd, idMainProfile)
	r, _, _ := procSendMessageW.Call(combo, cbGetCurSel, 0, 0)
	i := int(int32(r))
	if i < 0 || i >= len(w.state.Profiles) || i == w.state.profileIndex() {
		return
	}
	name := w.state.Profiles[i]
	if w.busy || !w.leaveSettings() || messageBoxOwned(w.hwnd, profileQuestion(name), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		w.fillProfiles() // back to the one it serves
		return
	}
	t := w.t
	w.run("Switching to "+name+"…", func() opResult {
		if err := config.WriteActiveProfile(runtime.ConfigPathDefault(), name); err != nil {
			return opResult{err: err}
		}
		_ = vaultops.Lock(t.environment()) // it may be locked, or not running
		if err := t.reloadEnv(); err != nil {
			return opResult{err: err}
		}
		aligned, err := restartAgent(t)
		if err != nil {
			return opResult{err: err}
		}
		if !vaultops.VaultExists(t.environment().VaultPath) {
			return opResult{status: "The profile " + name + " has no vault yet. Create it on the Vault tab."}
		}
		return opResult{status: "The agent serves the profile " + name + "." + alignedNote(aligned)}
	})
	w.restartPending = false
	w.loadSettings()
}
