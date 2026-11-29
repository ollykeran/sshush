package tray

import (
	"context"
	"fmt"
	goruntime "runtime"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/clipboard"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/info"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

const wmInfoDone = wmApp + 21 // there is something to show

// infoDialog is the open Info window's state. Only one is open at a time.
var infoDialog struct {
	sync.Mutex
	t    *tray
	font uintptr
	busy bool // diagnostics are being gathered; the window's thread's

	mu         sync.Mutex
	text, note string
}

var infoDialogProc uintptr

// Not where it is declared: the procedure leads back to what uses it.
func init() { infoDialogProc = windows.NewCallback(infoProc) }

// openInfo shows the Info window: over the main window if that is open.
func (t *tray) openInfo() {
	if h := mainWindowHwnd.Load(); h != 0 {
		t.openMain() // brings it forward
		procPostMessageW.Call(h, wmCommand, idMainInfo, 0)
		return
	}
	go func() {
		if err := t.showInfo(0); err != nil {
			showError(err.Error())
		}
	}()
}

// infoWindow shows the Info window over the main one until it is closed.
func (w *mainWindow) infoWindow() {
	w.run("Info…", func() opResult { return opResult{err: w.t.showInfo(w.hwnd)} })
}

func (t *tray) showInfo(owner uintptr) error {
	d := &infoDialog
	if !d.TryLock() {
		return nil // it is open
	}
	defer d.Unlock()
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	d.t, d.font, d.busy = t, 0, false
	d.mu.Lock()
	d.text, d.note = "", ""
	d.mu.Unlock()
	r, e := runTemplate(owner, infoTemplate(t.newRelease()), infoDialogProc)
	if d.font != 0 {
		procDeleteObject.Call(d.font)
	}
	if r == -1 {
		return fmt.Errorf("could not open the Info window: %w", e)
	}
	return nil
}

// gatherInfo finds out what the window shows.
func (t *tray) gatherInfo() (info.Info, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return info.Info{}, err
	}
	return info.Gather(*cfg, runtime.ConfigPathDefault(), t.environment().SocketPath), nil
}

// copyDiagnostics puts what a bug report needs on the clipboard.
func (t *tray) copyDiagnostics() error {
	i, err := t.gatherInfo()
	if err != nil {
		return err
	}
	o, err := t.doctorOptions()
	if err != nil {
		return err
	}
	o.Background = true // nothing that uses a key or the network
	text, err := info.Diagnostics(i, doctor.Run(context.Background(), o), o.System.Home())
	if err != nil {
		return err
	}
	return clipboard.Copy(text)
}

// infoDo does work on another goroutine, and shows what it returns.
func infoDo(hwnd uintptr, work func() (text, note string)) {
	go func() {
		text, note := work()
		infoDialog.mu.Lock()
		infoDialog.text, infoDialog.note = text, note
		infoDialog.mu.Unlock()
		procPostMessageW.Call(hwnd, wmInfoDone, 0, 0)
	}()
}

func infoProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &infoDialog
	switch msg {
	case wmInitDialog:
		themeWindow(hwnd)
		d.font = createFont(findMonoFace(), -scale(9*96/72+1, dpiOf(hwnd)), fwNormal, cleartypeQuality)
		procSendMessageW.Call(control(hwnd, idInfoText), wmSetFont, d.font, 0)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idCancel))
		t := d.t
		infoDo(hwnd, func() (string, string) {
			i, err := t.gatherInfo()
			if err != nil {
				return "", oneLine(err.Error())
			}
			return info.Text(i.Rows(time.Now()), "\r\n"), ""
		})
		return 0

	case wmInfoDone:
		d.mu.Lock()
		text, note := d.text, d.note
		d.mu.Unlock()
		d.busy = false
		procEnableWindow.Call(control(hwnd, idInfoCopy), 1)
		if text != "" {
			setText(control(hwnd, idInfoText), text)
		}
		if note != "" {
			setText(control(hwnd, idMessage), note)
		}
		return 1

	case wmCtlColorStatic:
		if lParam == control(hwnd, idInfoText) {
			return fieldCtlColor(wParam)
		}
		return themedCtlColor(msg, wParam, false)

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		if (wParam>>16)&0xFFFF != bnClicked {
			return 1
		}
		switch wParam & 0xFFFF {
		case idCancel, idOK: // also Esc and the close button
			procEndDialog.Call(hwnd, idCancel)
		case idInfoCopy:
			if d.busy {
				break
			}
			d.busy = true
			procEnableWindow.Call(control(hwnd, idInfoCopy), 0)
			setText(control(hwnd, idMessage), "Gathering diagnostics…")
			t := d.t
			infoDo(hwnd, func() (string, string) {
				if err := t.copyDiagnostics(); err != nil {
					return "", "Could not copy the diagnostics: " + oneLine(err.Error())
				}
				return "", "Copied, with your home folder shortened to ~. Look it over before you post it."
			})
		case idInfoDocs:
			if err := openPage(info.DocsURL); err != nil {
				setText(control(hwnd, idMessage), oneLine(err.Error()))
			}
		case idInfoUpdate:
			d.t.getUpdate()
		}
		return 1
	}
	return 0
}
