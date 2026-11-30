package tray

import (
	"errors"
	"fmt"
	"io/fs"
	goruntime "runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

var (
	procGetForegroundWindow          = user32.NewProc("GetForegroundWindow")
	procGetCurrentInputMessageSource = user32.NewProc("GetCurrentInputMessageSource")
	approvalDialogProc               uintptr
)

// Not where it is declared: the procedure leads back to what uses it.
func init() { approvalDialogProc = windows.NewCallback(approvalProc) }

const (
	wmApprovalGone = wmApp + 7 // the request no longer waits
	hwndTopmost    = ^uintptr(0)
	swpNoMoveSize  = 0x0001 | 0x0002
	dtWordBreak    = 0x10
	dtCalcRect     = 0x400
	dtEditControl  = 0x2000
	inputHardware  = 1 // IMO_HARDWARE
	inputSystem    = 4 // IMO_SYSTEM, such as a touch Windows makes a click of
)

// approvalDialog is the open dialog's. Only one is open at a time, and apart
// from hwnd it belongs to the thread that runs it.
var approvalDialog struct {
	hwnd   atomic.Uintptr
	t      *tray
	req    agent.ApprovalRequest
	state  agent.ApprovalState
	opened time.Time
	icon   uintptr
	result agent.ApprovalAnswer
	gate   inputGate
	ui     *uiCache
}

// approvalPlace gives the dialog the size its request needs, and its controls
// their places. It is called before the dialog is shown, so nothing moves under
// a click.
func approvalPlace(hwnd uintptr, r agent.ApprovalRequest, ui *uiCache) {
	procSendMessageW.Call(control(hwnd, idError), wmSetFont, ui.sectionFont(), 0)
	fields := approval.Fields(r)
	m := approvalMetrics{dpi: ui.dpi, check: control(hwnd, idApproveAllApps) != 0}
	m.heading = textHeight(control(hwnd, idError), approvalTextWidth(m.dpi))
	m.foot = textHeight(control(hwnd, idEdit), approvalFootWidth(m.dpi))
	m.lineH = textHeight(control(hwnd, int(approveLabel(0))), approvalFootWidth(m.dpi))
	for _, id := range []uint16{idApproveOnce, idApproveTimed, idApproveUntilLock, idCancel} {
		if control(hwnd, int(id)) != 0 {
			m.buttons = append(m.buttons, id)
		}
	}
	for _, f := range fields {
		m.labelW = max(m.labelW, textWidth(hwnd, f.Label)+scale(2, m.dpi))
	}
	for i, f := range fields {
		h := 0
		if !approvalScrolls(f.Value) {
			h = textHeight(control(hwnd, int(approveValue(i))), m.valueWidth())
		}
		m.values = append(m.values, h)
	}
	boxes, height := approvalLayout(m)
	for id, b := range boxes {
		procSetWindowPos.Call(control(hwnd, int(id)), 0, uintptr(b.x), uintptr(b.y), uintptr(b.w), uintptr(b.h), swpNoZOrderActivate)
	}

	var wr, cr [4]int32
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr)))
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&cr)))
	w := int32(scale(apWidth, m.dpi)) + (wr[2] - wr[0]) - cr[2]
	h := int32(height) + (wr[3] - wr[1]) - cr[3]
	x, y := (wr[0]+wr[2]-w)/2, (wr[1]+wr[3]-h)/2
	// Within what the taskbar leaves of the screen.
	info := struct {
		size          uint32
		monitor, work [4]int32
		flags         uint32
	}{size: 40}
	mon, _, _ := procMonitorFromWindow.Call(hwnd, monitorNearest)
	if r, _, _ := procGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&info))); r != 0 {
		x = max(min(x, info.work[2]-w), info.work[0])
		y = max(min(y, info.work[3]-h), info.work[1])
	}
	procSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), uintptr(w), uintptr(h), swpNoZOrderActivate)
}

// textHeight is how high a label's text is at width, broken into lines as the
// label breaks it.
func textHeight(hwnd uintptr, width int) int {
	font, _, _ := procSendMessageW.Call(hwnd, wmGetFont, 0, 0)
	dc, _, _ := procGetDC.Call(hwnd)
	defer procReleaseDC.Call(hwnd, dc)
	old, _, _ := procSelectObject.Call(dc, font)
	defer procSelectObject.Call(dc, old)
	p, _ := windows.UTF16FromString(windowText(hwnd))
	rc := [4]int32{0, 0, int32(width), 0}
	procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&p[0])), ^uintptr(0), uintptr(unsafe.Pointer(&rc)),
		dtWordBreak|dtCalcRect|dtNoPrefix|dtEditControl)
	return int(rc[3])
}

// isApproveLabel reports whether id labels one of the request's facts.
func isApproveLabel(id uint16) bool {
	return id >= idApproveRows && id < idApproveRows+40 && (id-idApproveRows)%2 == 0
}

// takeApprovals takes what waits in the agent for the user's approval.
func (t *tray) takeApprovals(s agent.ApprovalState) {
	t.approvals.set(s)
	if h := approvalDialog.hwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmApprovalGone, 0, 0) // if it is
	}
	select {
	case t.approvalKick <- struct{}{}:
	default: // it will look anyway
	}
}

// answerApprovals asks the user about what waits, for as long as the tray runs.
func (t *tray) answerApprovals() {
	goruntime.LockOSThread()
	for range t.approvalKick {
		for {
			req, state, ok := t.approvals.next()
			if !ok {
				break
			}
			t.askApproval(req, state)
		}
	}
}

// askApproval shows the dialog for req and has its answer sent.
func (t *tray) askApproval(req agent.ApprovalRequest, state agent.ApprovalState) {
	r := t.runApproval(req, state)
	t.approvals.answer(req.ID)
	if r != idOK && r != idCancel {
		return // it went, or could not be shown
	}
	answer := approvalDialog.result
	answer.ID = req.ID
	socketPath := t.environment().SocketPath
	go func() { // the agent may be having Windows Hello ask
		err := sendApproval(socketPath, answer)
		switch {
		case errors.Is(err, agent.ErrRefused):
			showToast("Denied: you could not be verified.")
		case err != nil && !errors.Is(err, agent.ErrIdentityNotFound):
			showToast("The agent did not take the answer: " + oneLine(err.Error()))
		}
	}()
}

// runApproval shows the dialog for req on this thread, which must be locked,
// and returns how it ended.
func (t *tray) runApproval(req agent.ApprovalRequest, state agent.ApprovalState) int {
	d := &approvalDialog
	d.t, d.req, d.state, d.result, d.gate = t, req, state, agent.ApprovalAnswer{}, inputGate{}
	unhook := hookApproval()
	r, _ := runTemplate(0, approvalTemplate(req, state), approvalDialogProc)
	unhook()
	d.hwnd.Store(0)
	if d.icon != 0 {
		procDestroyIcon.Call(d.icon)
		d.icon = 0
	}
	if d.ui != nil {
		d.ui.release()
		d.ui = nil
	}
	return r
}

func approvalProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &approvalDialog
	switch msg {
	case wmInitDialog:
		d.opened = approvalNow()
		d.hwnd.Store(hwnd)
		if d.req.Exe != "" && d.req.Via != agent.ViaWSL {
			if path, err := windows.UTF16PtrFromString(d.req.Exe); err == nil {
				var fi shFileInfo
				if r, _, _ := procSHGetFileInfoW.Call(uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&fi)), unsafe.Sizeof(fi), shgfiIcon); r != 0 {
					d.icon = fi.icon
					procSendMessageW.Call(control(hwnd, idApproveIcon), stmSetIcon, fi.icon, 0)
				}
			}
		}
		d.ui = newUICache(hwnd)
		approvalPlace(hwnd, d.req, d.ui)
		themeWindow(hwnd)
		procSetWindowPos.Call(hwnd, hwndTopmost, 0, 0, 0, 0, swpNoMoveSize)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idCancel))
		procMessageBeep.Call(mbIconExclamation)
		procPostMessageW.Call(hwnd, wmApprovalGone, 0, 0) // it may have gone already
		return 0

	case wmApprovalGone:
		if !d.t.approvals.waits(d.req.ID) {
			procEndDialog.Call(hwnd, idExtra)
		}
		return 1

	case wmCtlColorStatic, wmCtlColorDlg, wmCtlColorBtn:
		if id, _, _ := procGetDlgCtrlID.Call(lParam); msg == wmCtlColorStatic && isApproveLabel(uint16(id)) {
			return ctlColorText(msg, wParam, themeColor(secondaryText, colorBtnText))
		}
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		id, code := uint16(wParam&0xFFFF), (wParam>>16)&0xFFFF
		if code != bnClicked || approvalNow().Sub(d.opened) < approvalGuard {
			return 1
		}
		switch id {
		case idCancel:
			procEndDialog.Call(hwnd, idCancel)
		case idApproveOnce, idApproveTimed, idApproveUntilLock:
			if !isUserInput(hwnd, id) {
				setText(control(hwnd, idEdit), "That was not a click or key of yours, so it was not taken as an answer.")
				return 1
			}
			all, _, _ := procSendMessageW.Call(control(hwnd, idApproveAllApps), bmGetCheck, 0, 0)
			d.result = approvalAnswer(id, d.state.Remember, all == 1)
			procEndDialog.Call(hwnd, idOK)
		}
		return 1
	}
	return 0
}

// showApproval puts what config says of approval into its controls.
func (w *mainWindow) showApproval() {
	s, err := config.ReadCoreSettings(runtime.ConfigPathDefault())
	if err != nil {
		s = config.CoreSettings{}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.ApprovalMode = "unreadable"
	}
	procSendMessageW.Call(control(w.hwnd, idActAsk), cbSetCurSel, uintptr(approvalModeIndex(s.ApprovalMode)), 0)
	procSendMessageW.Call(control(w.hwnd, idActAskHello), bmSetCheck, boolArg(s.ApprovalHello), 0)
	setText(control(w.hwnd, idVaultAskCaption), approvalCaption(s.ApprovalMode))
}

// approvalChanged saves what the controls say. The agent reads it as it starts.
func (w *mainWindow) approvalChanged() {
	sel, _, _ := procSendMessageW.Call(control(w.hwnd, idActAsk), cbGetCurSel, 0, 0)
	checked, _, _ := procSendMessageW.Call(control(w.hwnd, idActAskHello), bmGetCheck, 0, 0)
	i := int(int32(sel))
	path := runtime.ConfigPathDefault()
	s, err := config.ReadCoreSettings(path)
	if err == nil && checked == 1 && !s.ApprovalHello {
		err = osHelloAvailable()
	}
	if err == nil && i >= 0 && i < len(approvalModes) {
		s.ApprovalMode, s.ApprovalHello = approvalModes[i].mode, checked == 1
		err = config.WriteCoreSettingsToPath(path, s)
	}
	if err != nil {
		w.setStatus("Not saved: "+oneLine(err.Error()), true)
		w.showApproval()
		return
	}
	if f := &w.settings; f.loaded { // an open Settings page must not put it back
		f.saved.ApprovalMode, f.saved.ApprovalHello = s.ApprovalMode, s.ApprovalHello
		f.edit.ApprovalMode, f.edit.ApprovalHello = s.ApprovalMode, s.ApprovalHello
	}
	note := " It applies when the agent next starts."
	if canRestart(w.state) {
		w.restartPending = true
		note = " Restart the agent to apply it."
	}
	w.setStatus("Saved."+note, false)
	if !w.busy {
		w.updateButtons()
	}
}

// showGrants lists what may use keys without asking, and offers to revoke it.
func (w *mainWindow) showGrants() {
	socketPath := w.t.environment().SocketPath
	w.run("Asking the agent…", func() opResult {
		s, err := agent.Open(socketPath)
		if err != nil {
			return opResult{err: errors.New("the agent is not running")}
		}
		defer s.Close()
		grants, err := s.Grants()
		if err != nil {
			return opResult{err: approvalUnavailable(err)}
		}
		res := opResult{report: grantsText(grants), reportFlags: mbIconInformation}
		if len(grants) > 0 {
			res.onYes = w.revokeAll
		}
		return res
	})
}

func (w *mainWindow) revokeAll() {
	socketPath := w.t.environment().SocketPath
	w.run("Revoking…", func() opResult {
		s, err := agent.Open(socketPath)
		if err != nil {
			return opResult{err: errors.New("the agent is not running")}
		}
		defer s.Close()
		if err := s.RevokeGrants(""); err != nil {
			return opResult{err: approvalUnavailable(err)}
		}
		return opResult{status: "Revoked all remembered approvals."}
	})
}

// setConfirm has the selected key asked about before each use, or no more.
// Less protection is asked about first.
func (w *mainWindow) setConfirm(on bool) {
	sel := w.selected()
	if sel == nil || sel.Fingerprint == "" || w.busy {
		return
	}
	if !on && messageBoxOwned(w.hwnd, "Stop asking before each use of "+identityName(*sel)+"?\n\nOnly the Approval setting will then say whether programs may use it without asking you.",
		mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		w.updateButtons() // the box goes back
		return
	}
	id, socketPath := *sel, w.t.environment().SocketPath
	w.run("Changing the key…", func() opResult {
		s, err := agent.Open(socketPath)
		if err != nil {
			return opResult{err: errors.New("the agent is not running")}
		}
		defer s.Close()
		policies, err := s.KeyPolicies()
		if err != nil {
			return opResult{err: approvalUnavailable(err)}
		}
		p := policies[id.Fingerprint]
		p.Confirm = on
		if err := s.SetKeyPolicy(id.Fingerprint, p); err != nil {
			return opResult{err: approvalUnavailable(err)}
		}
		if p.Confirm {
			return opResult{status: identityName(id) + " needs your approval each time it is used."}
		}
		return opResult{status: identityName(id) + " no longer needs approval of its own."}
	})
}

func approvalUnavailable(err error) error {
	switch {
	case errors.Is(err, agent.ErrVaultLocked):
		return errors.New("unlock the agent first")
	case errors.Is(err, agent.ErrIdentityNotFound):
		return errors.New("the agent does not hold that key")
	case approval.Unavailable(err):
		return errors.New("the running agent cannot ask for approval; restart it if it is an older sshush")
	}
	return fmt.Errorf("the agent did not do it: %w", err)
}
