package tray

import (
	"context"
	"maps"
	"os"
	"slices"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/platform"
	"golang.org/x/sys/windows"
)

var (
	procShellNotifyIconW   = shell32.NewProc("Shell_NotifyIconW")
	procSHGetFileInfoW     = shell32.NewProc("SHGetFileInfoW")
	procFindWindowExW      = user32.NewProc("FindWindowExW")
	procGetWindowProcessID = user32.NewProc("GetWindowThreadProcessId")
)

const (
	wmMainActivity  = wmApp + 5 // the agent recorded something
	wmSetRedraw     = 0x000B
	lvmSetImageList = lvmFirst + 3
	lvmGetTopIndex  = lvmFirst + 39
	lvmSetItemW     = lvmFirst + 76
	lvsilSmall      = 1
	lvsExSubImages  = 0x2
	lvifImage       = 0x2
	imageNone       = -2 // I_IMAGENONE
	shgfiIcon       = 0x100
	shgfiSmallIcon  = 0x1
	nimModify       = 1
	nifInfo         = 0x10
	niifInfo        = 0x1
	niifNoSound     = 0x10
	niifRespectTime = 0x80
	// The notification area icon is the systray library's: its window's
	// class, and the id it gives the icon.
	systrayClass = "SystrayClass"
	systrayIcon  = 100
	// notifyPolicyValue is the registry value the notification settings are
	// kept in.
	notifyPolicyValue = "NotifyPolicy"
	// activityAgain is how long until an agent that gives no log is asked
	// again: it may have been restarted as one that does.
	activityAgain = 30 * time.Second
)

// notifyIconData is NOTIFYICONDATAW.
type notifyIconData struct {
	size               uint32
	hwnd               uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, stateMask   uint32
	info               [256]uint16
	version            uint32
	infoTitle          [64]uint16
	infoFlags          uint32
	guid               windows.GUID
	balloonIcon        uintptr
}

// shFileInfo is SHFILEINFOW.
type shFileInfo struct {
	icon        uintptr
	_           int32  // iIcon
	_           uint32 // dwAttributes
	displayName [260]uint16
	typeName    [80]uint16
}

// notifyPolicy is the tray's current notification settings.
func (t *tray) notifyPolicy() NotifyPolicy {
	t.policyMu.Lock()
	defer t.policyMu.Unlock()
	p := t.notify
	if len(t.marked) > 0 {
		p.Marked = maps.Clone(p.Marked)
		if p.Marked == nil {
			p.Marked = map[string]bool{}
		}
		maps.Copy(p.Marked, t.marked)
	}
	return p
}

// learnMarks takes over the marks the agent keeps. While it does not say, as a
// locked one does not, they stay as they were.
func (t *tray) learnMarks() {
	s, err := agent.Open(t.environment().SocketPath)
	if err != nil {
		return
	}
	defer s.Close()
	if all, err := s.KeyMeta(); err == nil {
		t.setMarks(all)
	}
}

func (t *tray) setMarks(all map[string]agent.KeyMeta) {
	marked := map[string]bool{}
	for fp, m := range all {
		if m.Notify {
			marked[fp] = true
		}
	}
	t.policyMu.Lock()
	t.marked = marked
	t.policyMu.Unlock()
}

// setNotifyPolicy changes them and remembers the change.
func (t *tray) setNotifyPolicy(p NotifyPolicy) {
	t.policyMu.Lock()
	// What the agent keeps is not this PC's to.
	p.Marked = maps.Clone(p.Marked)
	maps.DeleteFunc(p.Marked, func(fp string, _ bool) bool { return t.marked[fp] && !t.notify.Marked[fp] })
	t.notify = p
	t.policyMu.Unlock()
	saveSetting(notifyPolicyValue, p.encode())
}

// watchActivity follows the agent's log for as long as the tray runs.
func (t *tray) watchActivity() {
	t.notify = decodeNotifyPolicy(loadSetting(notifyPolicyValue))
	go func() {
		n := notifier{started: time.Now()}
		for {
			err := audit.Follow(context.Background(), func() string { return t.environment().SocketPath }, "", 0,
				func(page agent.EventPage) {
					t.activity.add(page)
					if t.notifyPolicy().MarkedOnly && slices.ContainsFunc(page.Events, func(e agent.Event) bool { return e.Op == agent.EventSign }) {
						t.learnMarks()
					}
					for _, e := range page.Events {
						if text := n.text(e, t.notifyPolicy()); text != "" {
							showToast(text)
						}
					}
					notifyActivity()
				})
			t.activity.fail(err)
			notifyActivity()
			time.Sleep(activityAgain)
			// What it gives from now may be repeated from the start.
			n.started = time.Now()
			t.activity.clear()
		}
	}()
}

// watchCertificates says, where that is turned on, when a certificate is about
// to expire, for as long as the tray runs.
func (t *tray) watchCertificates() {
	var n certNotifier
	for ; ; time.Sleep(time.Minute) {
		if !t.notifyPolicy().CertExpiry {
			continue
		}
		for _, text := range n.texts(Probe(t.environment().SocketPath).Keys, time.Now()) {
			showToast(text)
		}
	}
}

// notifyActivity tells an open main window that there is more to show.
func notifyActivity() {
	if h := mainWindowHwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmMainActivity, 0, 0)
	}
}

// showToast says text in a notification from the tray's icon. Windows shows
// it as a toast, and leaves it out while the user is not to be disturbed.
func showToast(text string) {
	class, _ := windows.UTF16PtrFromString(systrayClass)
	var hwnd uintptr
	for {
		// There can be other programs' trays made with the same library.
		hwnd, _, _ = procFindWindowExW.Call(0, hwnd, uintptr(unsafe.Pointer(class)), 0)
		if hwnd == 0 {
			return
		}
		var pid uint32
		procGetWindowProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == windows.GetCurrentProcessId() {
			break
		}
	}
	nid := notifyIconData{hwnd: hwnd, id: systrayIcon, flags: nifInfo, infoFlags: niifInfo | niifNoSound | niifRespectTime}
	nid.size = uint32(unsafe.Sizeof(nid))
	fill := func(dst []uint16, s string) {
		u, err := windows.UTF16FromString(s)
		if err != nil {
			return
		}
		copy(dst[:len(dst)-1], u) // the last stays the NUL
	}
	fill(nid.infoTitle[:], "sshush")
	fill(nid.info[:], text)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

// initActivity fills in the Activity page's list columns and settings.
func (w *mainWindow) initActivity() {
	list := control(w.hwnd, idActList)
	style := uintptr(lvsExFullRowSelect | lvsExDoubleBuffer | lvsExSubImages)
	procSendMessageW.Call(list, lvmSetExtendedStyle, style, style)
	for i, name := range activityColumns {
		text, _ := windows.UTF16PtrFromString(name)
		col := lvColumn{mask: lvcfText | lvcfWidth, cx: 80, text: text}
		procSendMessageW.Call(list, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	px := uintptr(scale(glyphPixels, w.ui.dpi))
	w.appImages, _, _ = procImageListCreate.Call(px, px, ilcColor32, 8, 8)
	// The list frees it with itself.
	procSendMessageW.Call(list, lvmSetImageList, lvsilSmall, w.appImages)
	w.appIcons = map[string]int32{}

	for _, m := range approvalModes {
		text, _ := windows.UTF16PtrFromString(m.label)
		procSendMessageW.Call(control(w.hwnd, idActAsk), cbAddString, 0, uintptr(unsafe.Pointer(text)))
	}
	w.showApproval()

	p := w.t.notifyPolicy()
	procSendMessageW.Call(control(w.hwnd, idActNotify), bmSetCheck, boolArg(p.On), 0)
	procSendMessageW.Call(control(w.hwnd, idActNotifyMarked), bmSetCheck, boolArg(p.MarkedOnly), 0)
	procSendMessageW.Call(control(w.hwnd, idActNotifyCert), bmSetCheck, boolArg(p.CertExpiry), 0)
}

// appIcon is the index in the list's images of e's program's icon, or
// imageNone: a program in WSL has none, and one that has gone may not either.
func (w *mainWindow) appIcon(e agent.Event) int32 {
	if e.Exe == "" || e.Via == agent.ViaWSL || w.appImages == 0 {
		return imageNone
	}
	if i, ok := w.appIcons[e.Exe]; ok {
		return i
	}
	image := int32(imageNone)
	if path, err := windows.UTF16PtrFromString(e.Exe); err == nil {
		var fi shFileInfo
		r, _, _ := procSHGetFileInfoW.Call(uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&fi)), unsafe.Sizeof(fi), shgfiIcon|shgfiSmallIcon)
		if r != 0 && fi.icon != 0 {
			i, _, _ := procImageListReplaceIcon.Call(w.appImages, ^uintptr(0), fi.icon)
			if int32(i) >= 0 {
				image = int32(i)
			}
			procDestroyIcon.Call(fi.icon)
		}
	}
	w.appIcons[e.Exe] = image
	return image
}

// fillActivity shows the events that match the filter, keeping the list where
// it is scrolled to.
func (w *mainWindow) fillActivity() {
	if w.page != pageActivity {
		return
	}
	list := control(w.hwnd, idActList)
	events, status := w.t.activity.matching(windowText(control(w.hwnd, idActFilter)))
	top, _, _ := procSendMessageW.Call(list, lvmGetTopIndex, 0, 0)
	if top > 0 {
		top += uintptr(max(len(events)-w.activityShown, 0)) // newer ones go above
	}
	w.activityShown = len(events)

	procSendMessageW.Call(list, wmSetRedraw, 0, 0)
	procSendMessageW.Call(list, lvmDeleteAllItems, 0, 0)
	for i, e := range events {
		for col, text := range activityRow(e) {
			p, err := windows.UTF16PtrFromString(text)
			if err != nil {
				continue
			}
			item := lvItem{mask: lvifText | lvifImage, item: int32(i), subItem: int32(col), text: p, image: imageNone}
			if col == activityAppColumn {
				item.image = w.appIcon(e)
			}
			msg := uintptr(lvmSetItemW)
			if col == 0 {
				msg = lvmInsertItemW
			}
			procSendMessageW.Call(list, msg, 0, uintptr(unsafe.Pointer(&item)))
		}
	}
	if n := len(events); n > 0 && top > 0 {
		procSendMessageW.Call(list, lvmEnsureVisible, uintptr(n-1), 0)
		procSendMessageW.Call(list, lvmEnsureVisible, min(top, uintptr(n-1)), 0)
	}
	w.sizeActivityColumns()
	procSendMessageW.Call(list, wmSetRedraw, 1, 0)
	procRedrawWindow.Call(list, 0, 0, rdwInvalidate|rdwErase)
	if !w.busy {
		w.setStatus(status, false)
	}
}

// sizeActivityColumns fits the list's columns to their text, the last to what
// width is left.
func (w *mainWindow) sizeActivityColumns() {
	list := control(w.hwnd, idActList)
	for i := range activityColumns {
		procSendMessageW.Call(list, lvmSetColumnWidth, uintptr(i), lvscwAutosizeHeader)
	}
}

// activityCommand handles a notification from one of the Activity page's
// controls, reporting whether it was one.
func (w *mainWindow) activityCommand(id, code uint16) bool {
	if !activityPage[id] {
		return false
	}
	switch {
	case id == idActFilter && code == enChange:
		w.fillActivity()
	case id == idActAsk && code == cbnSelChange, id == idActAskHello && code == bnClicked:
		w.approvalChanged()
	case code != bnClicked:
	case id == idActGrants:
		w.showGrants()
	case id == idActOpenLog:
		w.openLogFile()
	case id == idActNotify || id == idActNotifyMarked || id == idActNotifyCert:
		checked := func(id int) bool {
			r, _, _ := procSendMessageW.Call(control(w.hwnd, id), bmGetCheck, 0, 0)
			return r == 1
		}
		p := w.t.notifyPolicy()
		p.On, p.MarkedOnly, p.CertExpiry = checked(idActNotify), checked(idActNotifyMarked), checked(idActNotifyCert)
		w.t.setNotifyPolicy(p)
		w.updateActivity()
	}
	return true
}

// updateActivity enables what the Activity page's settings allow.
func (w *mainWindow) updateActivity() {
	procEnableWindow.Call(control(w.hwnd, idActNotifyMarked), boolArg(w.t.notifyPolicy().On))
}

// openLogFile opens the agent's log in the program for .log files.
func (w *mainWindow) openLogFile() {
	cfg, err := LoadConfig()
	if err != nil {
		w.setStatus("Could not read the config: "+oneLine(err.Error()), true)
		return
	}
	path := platform.AgentLogPath(cfg.Log.File)
	if _, err := os.Stat(path); err != nil {
		w.setStatus("There is no log file yet: the agent makes it when it starts, unless logging is off.", true)
		return
	}
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(path)
	if err == nil {
		err = windows.ShellExecute(windows.Handle(w.hwnd), verb, file, nil, nil, windows.SW_SHOWNORMAL)
	}
	if err != nil {
		w.setStatus("Could not open the log file: "+oneLine(err.Error()), true)
	}
}

// toggleNotify marks the selected key to be notified of, or takes the mark off.
func (w *mainWindow) toggleNotify() {
	sel := w.selected()
	if sel == nil || sel.Fingerprint == "" {
		return
	}
	if w.state.Meta != nil && !w.busy {
		// The agent keeps the mark; one this tray kept before gives way to it.
		id, t, on := *sel, w.t, !w.t.notifyPolicy().Marked[sel.Fingerprint]
		w.run("Saving…", func() opResult {
			if err := editMeta(t.environment().SocketPath, id.Fingerprint, agent.KeyMetaEdit{Notify: &on}); err != nil {
				return opResult{err: err}
			}
			t.policyMu.Lock()
			own := t.notify
			t.policyMu.Unlock()
			if own.Marked[id.Fingerprint] {
				t.setNotifyPolicy(own.toggled(id.Fingerprint))
			}
			t.learnMarks()
			return opResult{status: notifyStatus(identityName(id), on, own.On)}
		})
		return
	}
	p := w.t.notifyPolicy().toggled(sel.Fingerprint)
	w.t.setNotifyPolicy(p)
	w.setStatus(notifyStatus(identityName(*sel), p.Marked[sel.Fingerprint], p.On), false)
}

// notifyStatus says what marking a key does. on says that notifications are.
func notifyStatus(name string, marked, on bool) string {
	if !marked {
		return name + " is no longer marked to notify of."
	}
	text := name + " is marked to notify of when it is used."
	if !on {
		text += " Turn notifications on in the Activity tab."
	}
	return text
}
