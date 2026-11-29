package tray

import (
	"context"
	"errors"
	"fmt"
	goruntime "runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/clipboard"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/gitsign"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// toolTimeout bounds what gh, glab and git are run for.
const toolTimeout = time.Minute

// initHosts makes the Known hosts page's list ready.
func (w *mainWindow) initHosts() {
	list := control(w.hwnd, idHostsList)
	style := uintptr(lvsExFullRowSelect | lvsExDoubleBuffer)
	procSendMessageW.Call(list, lvmSetExtendedStyle, style, style)
	for i, name := range hostsColumns {
		text, _ := windows.UTF16PtrFromString(name)
		col := lvColumn{mask: lvcfText | lvcfWidth, cx: 80, text: text}
		procSendMessageW.Call(list, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
}

// loadHosts reads known_hosts and shows it.
func (w *mainWindow) loadHosts() {
	path, err := knownhosts.Path()
	if err == nil {
		w.knownAll, err = knownhosts.List(path)
	}
	w.fillHosts()
	if err != nil {
		w.setStatus("Could not read known_hosts: "+oneLine(err.Error()), true)
	}
}

// fillHosts shows the entries that match the search.
func (w *mainWindow) fillHosts() {
	list := control(w.hwnd, idHostsList)
	w.known = hostsMatching(w.knownAll, windowText(control(w.hwnd, idHostsFilter)))
	procSendMessageW.Call(list, wmSetRedraw, 0, 0)
	procSendMessageW.Call(list, lvmDeleteAllItems, 0, 0)
	for i, e := range w.known {
		for col, text := range hostsRow(e) {
			p, err := windows.UTF16PtrFromString(text)
			if err != nil {
				continue
			}
			item := lvItem{mask: lvifText, item: int32(i), subItem: int32(col), text: p}
			msg := uintptr(lvmSetItemTextW)
			index := uintptr(i)
			if col == 0 {
				msg, index = lvmInsertItemW, 0
			}
			procSendMessageW.Call(list, msg, index, uintptr(unsafe.Pointer(&item)))
		}
	}
	for i := range hostsColumns {
		procSendMessageW.Call(list, lvmSetColumnWidth, uintptr(i), lvscwAutosizeHeader)
	}
	procSendMessageW.Call(list, wmSetRedraw, 1, 0)
	procRedrawWindow.Call(list, 0, 0, rdwInvalidate|rdwErase)
	if w.page == pageHosts && !w.busy {
		w.setStatus(fmt.Sprintf("%s in known_hosts, %d shown.", plural(len(w.knownAll), "key"), len(w.known)), false)
	}
}

// hostsCommand handles a notification from one of the Known hosts page's
// controls, reporting whether it was one.
func (w *mainWindow) hostsCommand(id, code uint16) bool {
	if !hostsPage[id] {
		return false
	}
	switch {
	case id == idHostsFilter && code == enChange:
		w.fillHosts()
	case code != bnClicked:
	case id == idHostsRefresh:
		w.loadHosts()
	case id == idHostsRemove:
		w.removeHost()
	}
	return true
}

// removeHost takes the selected entry out of known_hosts.
func (w *mainWindow) removeHost() {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, idHostsList), lvmGetNextItem, ^uintptr(0), lvniSelected)
	i := int(int32(r))
	if i < 0 || i >= len(w.known) {
		w.setStatus("Select the host to remove.", false)
		return
	}
	e := w.known[i]
	if messageBoxOwned(w.hwnd, hostsQuestion(e), mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		return
	}
	path, err := knownhosts.Path()
	gone := false
	if err == nil {
		gone, err = knownhosts.RemoveEntry(path, e)
	}
	w.loadHosts()
	switch {
	case err != nil:
		w.setStatus("Could not remove it: "+oneLine(err.Error()), true)
	case !gone:
		w.setStatus("It was no longer in known_hosts.", false)
	default:
		w.setStatus("Removed "+hostsRow(e)[0]+" from known_hosts.", false)
	}
}

// giving is the selected key, when it can be used elsewhere.
func (w *mainWindow) giving() (id vaultops.IdentityView, pub ssh.PublicKey, ok bool) {
	sel := w.selected()
	if w.busy || !canGive(w.state, sel) {
		return id, nil, false
	}
	pub, err := ssh.ParsePublicKey(sel.PublicKey)
	return *sel, pub, err == nil
}

// deploy lets the selected key in to a server. 'sshush copy-id' does, in a
// window of its own: the server may ask anything.
func (w *mainWindow) deploy() {
	id, _, ok := w.giving()
	if !ok {
		return
	}
	hwnd := w.hwnd
	w.run("Waiting for a server…", func() opResult {
		spec := inputSpec{title: "Deploy to server", okLabel: "Deploy",
			message: "The server to let " + identityName(id) + " in to, as user@host or user@host:port. A window opens to sign in to it."}
		for {
			b, button, err := promptInput(hwnd, spec)
			if err != nil {
				return opResult{err: err}
			}
			if button != idOK {
				return opResult{}
			}
			target := strings.TrimSpace(string(b))
			if _, err := copyid.ParseTarget(target); err != nil {
				spec.initial, spec.errText = target, err.Error()
				continue
			}
			err = doctor.Local(runtime.ConfigPathDefault()).Console(false, "copy-id", "-i", id.Fingerprint, target)
			return done("Deploying "+identityName(id)+" goes on in the window that opened.", err)
		}
	})
}

// addToSite adds the selected key to the user's account on site.
func (w *mainWindow) addToSite(site forge.Site) {
	id, pub, ok := w.giving()
	if !ok {
		return
	}
	hwnd := w.hwnd
	w.run("Adding the key to "+site.Name+"…", func() opResult {
		_, button, err := promptInput(hwnd, inputSpec{title: "Add to " + site.Name, noField: true,
			message:    "Add " + identityName(id) + " to your " + site.Name + " account: to sign in with, or to verify signed commits with?",
			okLabel:    "To sign in",
			extraLabel: "To sign commits"})
		if err != nil {
			return opResult{err: err}
		}
		if button == idCancel {
			return opResult{}
		}
		return giveToSite(site, id, pub, button == idExtra)
	})
}

func giveToSite(site forge.Site, id vaultops.IdentityView, pub ssh.PublicKey, signing bool) opResult {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	err := site.Add(ctx, forge.Local, pub, id.Comment, signing)
	if !errors.Is(err, forge.ErrByHand) {
		return done("Added "+identityName(id)+" to "+site.Name+".", err)
	}
	if err := clipboard.Copy(forge.Line(pub, id.Comment)); err != nil {
		return opResult{err: err}
	}
	err = platform.OpenURL(site.URL)
	return done("Copied the public key: paste it into the page that opened, as "+site.Program+" is not installed or not signed in.", err)
}

// useForSigning has git sign commits with the selected key.
func (w *mainWindow) useForSigning() {
	id, pub, ok := w.giving()
	if !ok {
		return
	}
	hwnd := w.hwnd
	w.run("Looking at git's settings…", func() opResult {
		ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
		defer cancel()
		plan, err := gitsign.MakePlan(ctx, gitsign.LocalGit, gitsign.Options{Key: pub, Program: gitsign.Program()})
		if err != nil {
			return opResult{err: err}
		}
		res := opResult{status: "Git signs with " + identityName(id) + ": commit with git commit -S."}
		if lines := plan.Lines(); len(lines) > 0 {
			text := "Have git sign commits with " + identityName(id) + "?\n\nIts settings for you change:\n\n" + strings.Join(lines, "\n")
			if messageBoxOwned(hwnd, text, mbYesNo|windows.MB_ICONQUESTION) != idYes {
				return opResult{}
			}
			if err := plan.Apply(ctx, gitsign.LocalGit); err != nil {
				return opResult{err: err}
			}
		}
		res.report = "Git signs with " + identityName(id) + " now, when told to with git commit -S.\n\n" +
			"Add the key to your GitHub account as a signing key too, so that the commits show as verified there?"
		res.reportFlags = windows.MB_ICONQUESTION
		res.onYes = func() {
			w.run("Adding the key to GitHub…", func() opResult { return giveToSite(forge.GitHub, id, pub, true) })
		}
		return res
	})
}

// editHosts changes the hosts the selected key is offered to.
func (w *mainWindow) editHosts() {
	id, _, ok := w.giving()
	if !ok {
		return
	}
	hwnd, socketPath := w.hwnd, w.t.environment().SocketPath
	spec := inputSpec{title: "Hosts", okLabel: "Save", extraLabel: "Every host",
		message: "The hosts to offer " + identityName(id) + " to, with spaces between them. A pattern such as *.corp.example will do.",
		initial: strings.Join(w.state.Hosts[id.Fingerprint].Hosts, " ")}
	w.run("Changing the key's hosts…", func() opResult {
		cfg, err := LoadConfig()
		if err != nil {
			return opResult{err: err}
		}
		for {
			b, button, err := promptInput(hwnd, spec)
			if err != nil {
				return opResult{err: err}
			}
			var hosts []string
			switch button {
			case idCancel:
				return opResult{}
			case idOK:
				if hosts, err = parseHosts(string(b)); err != nil {
					spec.initial, spec.errText = string(b), err.Error()
					continue
				}
			}
			e, err := SetHosts(socketPath, *cfg, id.Fingerprint, hosts)
			if err != nil {
				return opResult{err: approvalUnavailable(err)}
			}
			status := identityName(id) + " is offered to every host."
			if len(hosts) > 0 {
				status = identityName(id) + " is offered to " + strings.Join(hosts, ", ") + "."
			}
			return w.applySSHConfig(e, status, "OpenSSH 8.9 and later goes by this from now on. Write it into ssh config too, for anything older and for Git for Windows' ssh?")
		}
	})
}

// applySSHConfig asks about e, if it changes anything, and makes it.
func (w *mainWindow) applySSHConfig(e sshconfig.Edit, status, intro string) opResult {
	if !e.Changes() {
		return done(status, e.Apply()) // the keys' files may have gone
	}
	if messageBoxOwned(w.hwnd, diffQuestion(intro, e), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return opResult{status: status}
	}
	return done(status, e.Apply())
}

// sshHostDialog is the open ssh config form's state.
var sshHostDialog struct {
	sync.Mutex
	pub     ssh.PublicKey
	comment string
	host    sshconfig.Host
}

var sshHostDialogProc = windows.NewCallback(sshHostProc)

// addSSHHost adds a host to ssh's config that the selected key signs in to.
func (w *mainWindow) addSSHHost() {
	id, pub, ok := w.giving()
	if !ok {
		return
	}
	hwnd := w.hwnd
	w.run("Adding a host…", func() opResult {
		sshHostDialog.Lock()
		defer sshHostDialog.Unlock()
		sshHostDialog.pub, sshHostDialog.comment = pub, id.Comment
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		r, err := runTemplate(hwnd, sshHostTemplate(identityName(id)), sshHostDialogProc)
		if r == idCancel {
			return opResult{}
		}
		if r != idOK {
			return opResult{err: fmt.Errorf("could not open the form: %w", err)}
		}
		h := sshHostDialog.host
		path, err := sshconfig.Path()
		if err != nil {
			return opResult{err: err}
		}
		e, err := sshconfig.Plan(path, func(text string) (string, error) { return sshconfig.SetHost(text, h) }, pub)
		if err != nil {
			return opResult{err: err}
		}
		if e.Changes() && messageBoxOwned(hwnd, diffQuestion("Add "+h.Alias+"?", e), mbYesNo|windows.MB_ICONQUESTION) != idYes {
			return opResult{}
		}
		return done("'ssh "+h.Alias+"' signs in with "+identityName(id)+".", e.Apply())
	})
}

func sshHostProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmInitDialog:
		themeWindow(hwnd)
		procSetForegroundWindow.Call(hwnd)
		return 1 // the dialog manager focuses the first field

	case wmCtlColorStatic:
		return themedCtlColor(msg, wParam, lParam == control(hwnd, idError))

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		switch wParam & 0xFFFF {
		case idOK:
			text := func(id int) string { return windowText(control(hwnd, id)) }
			d := &sshHostDialog
			h, err := formHost(text(idFormAlias), text(idFormHost), text(idFormUser), text(idFormPort), text(idFormJump), d.pub, d.comment)
			if err != nil {
				setText(control(hwnd, idError), upperFirstRune(err.Error())+".")
				procRedrawWindow.Call(control(hwnd, idError), 0, 0, rdwInvalidate|rdwErase)
				procMessageBeep.Call(mbIconExclamation)
				return 1
			}
			d.host = h
			procEndDialog.Call(hwnd, idOK)
			return 1
		case idCancel:
			procEndDialog.Call(hwnd, idCancel)
			return 1
		}
	}
	return 0
}
