package tray

import (
	"context"
	"errors"
	"fmt"
	goruntime "runtime"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

const (
	wmDoctorDone = wmApp + 8 // the checks, or a fix, finished
	// doctorInterval is how often the checks run by themselves, for the icon's
	// badge, and doctorSettle how long after the agent changed.
	doctorInterval = time.Hour
	doctorSettle   = 5 * time.Second
	// doctorFixTimeout bounds one fix, the user's answer to Windows'
	// administrator prompt included.
	doctorFixTimeout = 5 * time.Minute
)

// doctorOptions are the checks to run for the tray. Its own environment is
// whatever it inherited, so the checks go by what new programs get.
func (t *tray) doctorOptions() (doctor.Options, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return doctor.Options{}, err
	}
	if cfg.AgentType == "" { // no file
		cfg.AgentType, cfg.PageantEmulation, cfg.CygwinSocket = config.AgentTypeKeys, true, platform.DefaultCygwinSocketPath()
	}
	socketPath := t.environment().SocketPath
	return doctor.Options{
		System:     doctor.Local(runtime.ConfigPathDefault()),
		Config:     *cfg,
		SocketPath: socketPath,
		UnlockPending: func(_ context.Context, pending []agent.PendingKey) error {
			var errs []error
			for _, p := range pending {
				err := UnlockKey(socketPath, p.Path, askKeyPassphrase)
				if errors.Is(err, errSkipped) {
					return errors.Join(append(errs, errCancelled)...)
				}
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		},
	}, nil
}

// watchDoctor runs the checks nobody needs to ask for, and the audit, now
// and then and when the agent has changed, and passes on how many fail.
func (t *tray) watchDoctor(found chan<- problems) {
	var r reminder
	timer := time.NewTimer(doctorSettle)
	for {
		select {
		case <-timer.C:
			if o, err := t.doctorOptions(); err == nil {
				o.Background = true
				found <- problems{doctor.Run(context.Background(), o).Count(doctor.Fail), t.auditNow(&r)}
			}
			timer.Reset(doctorInterval)
		case <-t.recheck:
			timer.Reset(doctorSettle)
		}
	}
}

// recheckSoon has watchDoctor run the checks once things have settled.
func (t *tray) recheckSoon() {
	select {
	case t.recheck <- struct{}{}:
	default: // already asked
	}
}

// doctorDialog is the open Doctor window's state. report, busy and the rest
// belong to its thread; next, under mu, is what a goroutine hands it.
var doctorDialog struct {
	sync.Mutex
	t      *tray
	report doctor.Report
	busy   bool

	mu   sync.Mutex
	next struct {
		report doctor.Report
		note   string
		err    error
	}
}

var doctorDialogProc uintptr

// Not where it is declared: the procedure leads back to what uses it.
func init() { doctorDialogProc = windows.NewCallback(doctorProc) }

// doctorWindow shows the Doctor window over the main one until it is closed.
func (w *mainWindow) doctorWindow() {
	w.run("Doctor…", func() opResult {
		doctorDialog.Lock()
		defer doctorDialog.Unlock()
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		doctorDialog.t = w.t
		if r, e := runTemplate(w.hwnd, doctorTemplate(), doctorDialogProc); r == -1 {
			return opResult{err: fmt.Errorf("could not open the Doctor window: %w", e)}
		}
		w.t.recheckSoon()
		return opResult{}
	})
}

// doctorStart runs the checks for the window hwnd, after fix if there is one.
func doctorStart(hwnd uintptr, working string, fix *doctor.Finding) {
	d := &doctorDialog
	d.busy = true
	setText(control(hwnd, idMessage), working)
	for _, id := range []int{idDoctorFix, idDoctorAgain} {
		procEnableWindow.Call(control(hwnd, id), 0)
	}
	t := d.t
	go func() {
		note := ""
		o, err := t.doctorOptions()
		if err == nil && fix != nil {
			ctx, cancel := context.WithTimeout(context.Background(), doctorFixTimeout)
			switch ferr := doctor.Apply(ctx, o.System, *fix); {
			case ferr == nil:
				note = fix.Title + ": done. "
			case errors.Is(ferr, errCancelled), errors.Is(ferr, platform.ErrElevationDeclined):
				note = fix.Title + ": left as it is. "
			default:
				note = fix.Title + ": " + oneLine(ferr.Error()) + ". "
			}
			cancel()
			// The fix may have moved the agent to another pipe.
			if fix.ID == "win.pipe-owner" {
				_, err = t.adoptConfigSocket()
			}
			t.refresh()
			if err == nil {
				o, err = t.doctorOptions()
			}
		}
		var report doctor.Report
		if err == nil {
			report = doctor.Run(context.Background(), o)
		}
		d.mu.Lock()
		d.next.report, d.next.note, d.next.err = report, note, err
		d.mu.Unlock()
		procPostMessageW.Call(hwnd, wmDoctorDone, 0, 0)
	}()
}

func doctorProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &doctorDialog
	switch msg {
	case wmInitDialog:
		d.report = nil
		themeWindow(hwnd)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idDoctorList))
		doctorStart(hwnd, "Checking…", nil)
		return 0

	case wmDoctorDone:
		d.mu.Lock()
		next := d.next
		d.mu.Unlock()
		d.busy, d.report = false, next.report
		fillList(control(hwnd, idDoctorList), doctorRows(d.report))
		procSendMessageW.Call(control(hwnd, idDoctorList), lbSetCurSel, 0, 0)
		procEnableWindow.Call(control(hwnd, idDoctorAgain), 1)
		if next.err != nil {
			setText(control(hwnd, idMessage), oneLine(next.err.Error()))
		} else {
			setText(control(hwnd, idMessage), next.note+doctorSummary(d.report))
		}
		doctorSelected(hwnd)
		return 1

	case wmCtlColorStatic:
		if lParam == control(hwnd, idDoctorDetail) {
			return fieldCtlColor(wParam)
		}
		return themedCtlColor(msg, wParam, false)

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit, wmCtlColorListBox:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		id, code := wParam&0xFFFF, (wParam>>16)&0xFFFF
		switch {
		case id == idDoctorList && code == lbnSelChange:
			doctorSelected(hwnd)
		case code != bnClicked:
		case id == idCancel: // also Esc and the close button
			if !d.busy {
				procEndDialog.Call(hwnd, idCancel)
			}
		case id == idDoctorAgain && !d.busy:
			doctorStart(hwnd, "Checking…", nil)
		case id == idDoctorFix && !d.busy:
			i := listSelection(control(hwnd, idDoctorList))
			if i < 0 || i >= len(d.report) || d.report[i].Fix == nil {
				break
			}
			f := d.report[i]
			if messageBoxOwned(hwnd, fixText(f.Fix)+"?", mbYesNo|windows.MB_ICONQUESTION) == idYes {
				doctorStart(hwnd, "Working…", &f)
			}
		}
		return 1
	}
	return 0
}

// doctorSelected shows the selected finding.
func doctorSelected(hwnd uintptr) {
	d := &doctorDialog
	i := listSelection(control(hwnd, idDoctorList))
	if i < 0 || i >= len(d.report) {
		setText(control(hwnd, idDoctorDetail), "")
		procEnableWindow.Call(control(hwnd, idDoctorFix), 0)
		return
	}
	setText(control(hwnd, idDoctorDetail), doctorDetail(d.report[i]))
	procEnableWindow.Call(control(hwnd, idDoctorFix), boolArg(!d.busy && d.report[i].Fix != nil))
}
