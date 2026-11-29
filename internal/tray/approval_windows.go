package tray

import (
	"context"
	"errors"
	"fmt"
	goruntime "runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/winhello"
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
}

// watchApprovals asks the user about what waits in the agent for their
// approval, for as long as the tray runs.
func (t *tray) watchApprovals() {
	kick := make(chan struct{}, 1)
	go approval.Follow(context.Background(), func() string { return t.environment().SocketPath }, func(s agent.ApprovalState) {
		t.approvals.set(s)
		if h := approvalDialog.hwnd.Load(); h != 0 {
			procPostMessageW.Call(h, wmApprovalGone, 0, 0) // if it is
		}
		select {
		case kick <- struct{}{}:
		default: // it will look anyway
		}
	})
	go func() {
		goruntime.LockOSThread()
		for range kick {
			for {
				req, state, ok := t.approvals.next()
				if !ok {
					break
				}
				t.askApproval(req, state)
			}
		}
	}()
}

// askApproval shows the dialog for req and has its answer sent.
func (t *tray) askApproval(req agent.ApprovalRequest, state agent.ApprovalState) {
	d := &approvalDialog
	d.t, d.req, d.state, d.result = t, req, state, agent.ApprovalAnswer{}
	r, _ := runTemplate(0, approvalTemplate(req, state), approvalDialogProc)
	d.hwnd.Store(0)
	if d.icon != 0 {
		procDestroyIcon.Call(d.icon)
		d.icon = 0
	}
	t.approvals.answer(req.ID)
	if r != idOK && r != idCancel {
		return // it went, or could not be shown
	}
	answer := d.result
	answer.ID = req.ID
	socketPath := t.environment().SocketPath
	go func() { // the agent may be having Windows Hello ask
		err := approval.Answer(socketPath, answer)
		switch {
		case errors.Is(err, agent.ErrRefused):
			showToast("Denied: you could not be verified.")
		case err != nil && !errors.Is(err, agent.ErrIdentityNotFound):
			showToast("The agent did not take the answer: " + oneLine(err.Error()))
		}
	}()
}

func approvalProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &approvalDialog
	switch msg {
	case wmInitDialog:
		d.opened = time.Now()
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
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		id, code := uint16(wParam&0xFFFF), (wParam>>16)&0xFFFF
		if code != bnClicked || time.Since(d.opened) < approvalGuard {
			return 1
		}
		switch id {
		case idCancel:
			procEndDialog.Call(hwnd, idCancel)
		case idApproveOnce, idApproveTimed, idApproveUntilLock:
			if !userInput(hwnd) {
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

// userInput reports whether what is being handled is a click or key press
// from a device, made in hwnd, which has the focus: not one another program
// sent or injected.
func userInput(hwnd uintptr) bool {
	if fg, _, _ := procGetForegroundWindow.Call(); fg != hwnd {
		return false
	}
	var source struct{ device, origin uint32 }
	if r, _, _ := procGetCurrentInputMessageSource.Call(uintptr(unsafe.Pointer(&source))); r == 0 {
		return false
	}
	return source.origin == inputHardware || source.origin == inputSystem
}

// revokeGrants has the agent forget what was allowed: the user has left.
func (t *tray) revokeGrants() {
	if s, err := agent.Open(t.environment().SocketPath); err == nil {
		_ = s.RevokeGrants("")
		s.Close()
	}
}

// showApproval puts what config says of approval into its controls.
func (w *mainWindow) showApproval() {
	s, err := config.ReadCoreSettings(runtime.ConfigPathDefault())
	if err != nil {
		s = config.CoreSettings{}
	}
	procSendMessageW.Call(control(w.hwnd, idActAsk), cbSetCurSel, uintptr(approvalModeIndex(s.ApprovalMode)), 0)
	procSendMessageW.Call(control(w.hwnd, idActAskHello), bmSetCheck, boolArg(s.ApprovalHello), 0)
}

// approvalChanged saves what the controls say. The agent reads it as it starts.
func (w *mainWindow) approvalChanged() {
	sel, _, _ := procSendMessageW.Call(control(w.hwnd, idActAsk), cbGetCurSel, 0, 0)
	checked, _, _ := procSendMessageW.Call(control(w.hwnd, idActAskHello), bmGetCheck, 0, 0)
	i := int(int32(sel))
	path := runtime.ConfigPathDefault()
	s, err := config.ReadCoreSettings(path)
	if err == nil && checked == 1 && !s.ApprovalHello {
		err = winhello.Available()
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
		return opResult{status: "Programs are asked about again before they use a key."}
	})
}

// toggleConfirm has the selected key asked about before each use, or no more.
func (w *mainWindow) toggleConfirm() {
	sel := w.selected()
	if sel == nil || sel.Fingerprint == "" {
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
		p.Confirm = !p.Confirm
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
