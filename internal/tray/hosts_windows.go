package tray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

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
	w.hostsSort = hostsByLine
}

// The list's heading, and what its arrows need.
const (
	hdmGetItemW    = 0x1200 + 11
	hdmSetItemW    = 0x1200 + 12
	hdiFormat      = 0x4
	hdfSortDown    = 0x200
	hdfSortUp      = 0x400
	lvnColumnClick = 0xFFFFFF94 // LVN_FIRST - 8
)

// hdItem is HDITEMW.
type hdItem struct {
	mask    uint32
	cxy     int32
	text    *uint16
	hbm     uintptr
	textMax int32
	fmt     int32
	lParam  uintptr
	image   int32
	order   int32
	typ     uint32
	filter  uintptr
	state   uint32
}

// nmListView is NMLISTVIEW, as far as is read.
type nmListView struct {
	hdr     nmHdr
	item    int32
	subItem int32
}

// showSort puts the arrow on the heading of the list id that it is sorted by,
// as o says, which Windows also gives screen readers as the column's sort
// order. The list has columns columns.
func (w *mainWindow) showSort(id uint16, columns int, o listOrder) {
	header, _, _ := procSendMessageW.Call(control(w.hwnd, int(id)), lvmGetHeader, 0, 0)
	for i := range columns {
		item := hdItem{mask: hdiFormat}
		procSendMessageW.Call(header, hdmGetItemW, uintptr(i), uintptr(unsafe.Pointer(&item)))
		item.fmt &^= hdfSortUp | hdfSortDown
		if i == o.col {
			item.fmt |= hdfSortUp
			if o.desc {
				item.fmt ^= hdfSortUp | hdfSortDown
			}
		}
		procSendMessageW.Call(header, hdmSetItemW, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
}

// clickedColumn is the column whose heading an LVN_COLUMNCLICK at lParam is
// for, or -1 when it is none of columns.
func clickedColumn(lParam uintptr, columns int) int {
	col := int((*(**nmListView)(unsafe.Pointer(&lParam))).subItem)
	if col < 0 || col >= columns {
		return -1
	}
	return col
}

// hostsNotify handles a notification from the list.
func (w *mainWindow) hostsNotify(code uint32, lParam uintptr) uintptr {
	switch code {
	case lvnColumnClick:
		col := clickedColumn(lParam, len(hostsColumns))
		if col < 0 {
			return 0
		}
		w.hostsSort = w.hostsSort.clicked(col)
		w.fillHosts()
	case lvnKeyDown:
		switch (*(**nmLVKeyDown)(unsafe.Pointer(&lParam))).vkey {
		case vkF5:
			w.hostsCommand(idHostsRefresh, bnClicked)
		case vkDelete:
			w.hostsCommand(idHostsRemove, bnClicked)
		case 'A':
			if ctrl, _, _ := procGetKeyState.Call(vkControl); ctrl&0x8000 != 0 {
				w.selectAllHosts()
			}
		}
	}
	return 0
}

// hostsSelected is the indexes in w.known of the selected entries.
func (w *mainWindow) hostsSelected() []int {
	list := control(w.hwnd, idHostsList)
	var out []int
	from := ^uintptr(0)
	for {
		r, _, _ := procSendMessageW.Call(list, lvmGetNextItem, from, lvniSelected)
		i := int(int32(r))
		if i < 0 || i >= len(w.known) {
			return out
		}
		out = append(out, i)
		from = uintptr(i)
	}
}

// selectAllHosts selects every row the list shows, as Ctrl+A does elsewhere.
func (w *mainWindow) selectAllHosts() {
	item := lvItem{stateMask: lvisSelected, state: lvisSelected}
	procSendMessageW.Call(control(w.hwnd, idHostsList), lvmSetItemState, ^uintptr(0), uintptr(unsafe.Pointer(&item)))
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

// fillHosts shows the entries that match the search, in the order chosen. The
// entries that were selected stay so, if they are still there.
func (w *mainWindow) fillHosts() {
	list := control(w.hwnd, idHostsList)
	var was []knownhosts.Entry
	for _, i := range w.hostsSelected() {
		was = append(was, w.known[i])
	}
	known := hostsMatching(w.knownAll, windowText(control(w.hwnd, idHostsFilter)))
	sortHosts(known, w.hostsSort)
	var selected []int
	for i, e := range known {
		if slices.ContainsFunc(was, func(o knownhosts.Entry) bool { return sameEntry(e, o) }) {
			selected = append(selected, i)
		}
	}
	w.known = known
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
	w.showSort(idHostsList, len(hostsColumns), w.hostsSort)
	for n, i := range selected {
		item := lvItem{stateMask: lvisSelected | lvisFocused, state: lvisSelected}
		if n == 0 {
			item.state |= lvisFocused
		}
		procSendMessageW.Call(list, lvmSetItemState, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
	if len(selected) > 0 {
		procSendMessageW.Call(list, lvmEnsureVisible, uintptr(selected[0]), 0)
	}
	procSendMessageW.Call(list, wmSetRedraw, 1, 0)
	procRedrawWindow.Call(list, 0, 0, rdwInvalidate|rdwErase)
	if w.page == pageHosts && !w.busy {
		w.setStatus(hostsStatus(len(w.knownAll), len(w.known)), false)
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
	case id == idHostsAdd:
		w.addHostKeys()
	}
	return true
}

// removeHost takes the selected entries out of known_hosts, after one
// question about them all.
func (w *mainWindow) removeHost() {
	var asked []knownhosts.Entry
	for _, i := range w.hostsSelected() {
		asked = append(asked, w.known[i])
	}
	if len(asked) == 0 {
		w.setStatus("Select the hosts to remove.", false)
		return
	}
	if messageBoxOwned(w.hwnd, hostsRemoveQuestion(asked), mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		return
	}
	path, err := knownhosts.Path()
	gone := 0
	if err == nil {
		gone, err = knownhosts.RemoveEntries(path, asked)
	}
	w.loadHosts()
	if err != nil {
		what := "them"
		if len(asked) == 1 {
			what = "it"
		}
		w.setStatus("Could not remove "+what+": "+oneLine(err.Error()), true)
		return
	}
	w.setStatus(hostsRemoved(asked, gone), false)
}

// scanTimeout bounds asking a host for its keys.
const scanTimeout = 15 * time.Second

// hostsAddDialog is the open Add host keys dialog's state: what its fields
// hold, the errors beside them, and, once it ends, what was asked for.
var hostsAddDialog struct {
	sync.Mutex
	host, lines       string
	hostErr, linesErr string
	addr              string             // the host to ask, as host:port
	entries           []knownhosts.Entry // or the lines pasted
}

var hostsAddDialogProc = windows.NewCallback(hostsAddProc)

// addHostKeys adds keys to known_hosts: those a host shows when asked, as
// ssh-keyscan does, or lines pasted. It shows them, and asks, first.
func (w *mainWindow) addHostKeys() {
	if w.busy {
		return
	}
	hwnd := w.hwnd
	w.run("Adding host keys…", func() opResult {
		d := &hostsAddDialog
		d.Lock()
		defer d.Unlock()
		d.host, d.lines, d.hostErr, d.linesErr = "", "", "", ""
		defer func() { d.entries = nil }()
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		for {
			d.addr, d.entries = "", nil
			r, err := runTemplate(hwnd, hostsAddTemplate(), hostsAddDialogProc)
			if r == idCancel {
				return opResult{}
			}
			if r != idAddAsk && r != idAddLinesOK {
				return opResult{err: fmt.Errorf("could not open the dialog: %w", err)}
			}
			d.hostErr, d.linesErr = "", ""
			path, err := knownhosts.Path()
			var existing []knownhosts.Entry
			if err == nil {
				existing, err = knownhosts.List(path)
			}
			if err != nil {
				return opResult{err: fmt.Errorf("could not read known_hosts: %w", err)}
			}
			plan := pastePlan(existing, d.entries)
			if d.addr != "" {
				ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
				keys, err := knownhosts.Scan(ctx, (&net.Dialer{}).DialContext, d.addr)
				cancel()
				if err != nil {
					d.hostErr = "Could not ask " + knownhosts.HostName(d.addr) + " for its keys: " + scanError(err) + "."
					continue
				}
				plan = scanPlan(existing, d.addr, keys)
			}
			q := plan.question()
			if q == "" {
				status, warning := plan.outcome()
				res := opResult{status: status, after: w.reloadHosts(status)}
				if warning != "" {
					res.report, res.reportFlags = warning, mbIconWarning
				}
				return res
			}
			flags := uint32(mbYesNo | windows.MB_ICONQUESTION)
			if d.addr != "" {
				flags |= mbDefButton2 // the keys are only what answered
			}
			if messageBoxOwned(hwnd, q, flags) != idYes {
				return opResult{}
			}
			if err := knownhosts.Append(path, plan.add); err != nil {
				return opResult{err: fmt.Errorf("could not add to known_hosts: %w", err)}
			}
			return opResult{status: plan.added(), after: w.reloadHosts(plan.added())}
		}
	})
}

const (
	dmSetDefID   = 0x0401
	bmSetStyle   = 0x00F4
	bsPushButton = 0x0
	enSetFocus   = 0x0100
	// maxPastedChars is what the field for lines takes: many keys.
	maxPastedChars = 64 << 10
)

// setDefaultButton makes id the button Enter presses, and shows it so.
func setDefaultButton(hwnd uintptr, id, other int) {
	procSendMessageW.Call(control(hwnd, other), bmSetStyle, bsPushButton, 1)
	procSendMessageW.Call(control(hwnd, id), bmSetStyle, bsDefPush, 1)
	procSendMessageW.Call(hwnd, dmSetDefID, uintptr(id), 0)
}

// hostsAddButtons enables each part's button once its field holds something.
func hostsAddButtons(hwnd uintptr) {
	for _, p := range [][2]int{{idAddHost, idAddAsk}, {idAddLines, idAddLinesOK}} {
		n, _, _ := procGetWindowTextLengthW.Call(control(hwnd, p[0]))
		procEnableWindow.Call(control(hwnd, p[1]), boolArg(n > 0))
	}
}

// hostsAddError shows why a part could not go on, beside it.
func hostsAddError(hwnd uintptr, id int, text string) {
	setText(control(hwnd, id), text)
	procRedrawWindow.Call(control(hwnd, id), 0, 0, rdwInvalidate|rdwErase)
}

func hostsAddProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &hostsAddDialog
	switch msg {
	case wmInitDialog:
		procSendMessageW.Call(control(hwnd, idAddLines), emSetLimitText, maxPastedChars, 0)
		setText(control(hwnd, idAddHost), d.host)
		setText(control(hwnd, idAddLines), d.lines)
		setText(control(hwnd, idAddHostError), d.hostErr)
		setText(control(hwnd, idAddLinesError), d.linesErr)
		hostsAddButtons(hwnd)
		themeWindow(hwnd)
		procSetForegroundWindow.Call(hwnd)
		focus := idAddHost
		if d.linesErr != "" || d.host == "" && d.lines != "" {
			focus = idAddLines
		}
		procSetFocus.Call(control(hwnd, focus))
		procSendMessageW.Call(control(hwnd, focus), emSetSel, 0, ^uintptr(0))
		if d.hostErr != "" || d.linesErr != "" {
			osBeep()
		}
		return 0 // focus set here, not by the dialog manager

	case wmCtlColorStatic:
		return themedCtlColor(msg, wParam, lParam == control(hwnd, idAddHostError) || lParam == control(hwnd, idAddLinesError))

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		id, code := int(wParam&0xFFFF), (wParam>>16)&0xFFFF
		switch {
		case id == idAddHost && code == enSetFocus:
			setDefaultButton(hwnd, idAddAsk, idAddLinesOK)
		case id == idAddLines && code == enSetFocus:
			setDefaultButton(hwnd, idAddLinesOK, idAddAsk)
		case id == idAddHost && code == enChange:
			hostsAddButtons(hwnd)
			hostsAddError(hwnd, idAddHostError, "")
		case id == idAddLines && code == enChange:
			hostsAddButtons(hwnd)
			hostsAddError(hwnd, idAddLinesError, "")
		case id == idAddAsk && code == bnClicked:
			d.host, d.lines = windowText(control(hwnd, idAddHost)), windowText(control(hwnd, idAddLines))
			addr, err := readHostAddr(d.host)
			if err != nil {
				hostsAddError(hwnd, idAddHostError, upperFirstRune(err.Error())+".")
				osBeep()
				return 1
			}
			d.addr = addr
			procEndDialog.Call(hwnd, idAddAsk)
		case id == idAddLinesOK && code == bnClicked:
			d.host, d.lines = windowText(control(hwnd, idAddHost)), windowText(control(hwnd, idAddLines))
			entries, err := readHostLines(d.lines)
			if err != nil {
				hostsAddError(hwnd, idAddLinesError, upperFirstRune(err.Error())+".")
				osBeep()
				return 1
			}
			d.entries = entries
			procEndDialog.Call(hwnd, idAddLinesOK)
		case id == idCancel: // also Esc and the close button
			procEndDialog.Call(hwnd, idCancel)
		default:
			return 0
		}
		return 1
	}
	return 0
}

// reloadHosts reads known_hosts again, after it was changed, and says status.
func (w *mainWindow) reloadHosts(status string) func() {
	return func() {
		w.loadHosts()
		if w.page == pageHosts && !w.busy && !w.statusErr {
			w.setStatus(status, false)
		}
	}
}

// scanError says why a host could not be asked, shortly.
func scanError(err error) string {
	var op *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded):
		return "it did not answer"
	case errors.As(err, &op) && op.Op == "dial":
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return "there is no such host"
		}
		return "it refused the connection"
	}
	return oneLine(err.Error())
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
	if err := osCopy(forge.Line(pub, id.Comment)); err != nil {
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
				osBeep()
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
