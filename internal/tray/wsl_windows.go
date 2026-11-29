package tray

import (
	"context"
	"errors"
	"fmt"
	goruntime "runtime"
	"slices"
	"sync"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/wslsetup"
	"golang.org/x/sys/windows"
)

const wmWSLDone = wmApp + 10 // the distros were asked, or one was changed

// wslDialog is the open WSL window's state. distros and busy belong to its
// thread; next, under mu, is what a goroutine hands it.
var wslDialog struct {
	sync.Mutex
	distros []wslDistro
	busy    bool

	mu   sync.Mutex
	next struct {
		distros []wslDistro
		note    string
	}
}

var wslDialogProc uintptr

// Not where it is declared: the procedure leads back to what uses it.
func init() { wslDialogProc = windows.NewCallback(wslProc) }

// wslWindow shows the WSL window over the main one until it is closed.
func (w *mainWindow) wslWindow() {
	w.run("WSL…", func() opResult {
		wslDialog.Lock()
		defer wslDialog.Unlock()
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		if r, e := runTemplate(w.hwnd, wslTemplate(), wslDialogProc); r == -1 {
			return opResult{err: fmt.Errorf("could not open the WSL window: %w", e)}
		}
		w.t.recheckSoon()
		return opResult{}
	})
}

// userDistros are the installed distros, less those of Docker Desktop and
// Podman.
func userDistros() []string {
	return slices.DeleteFunc(wslDistros(), func(n string) bool { return !doctor.IsUserDistro(n) })
}

// askDistros asks those that run how sshush stands there.
func askDistros(ctx context.Context, sys doctor.System) []wslDistro {
	names := userDistros()
	running := doctor.Running(ctx, sys)
	ask := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !slices.Contains(running, n) })
	answers := map[string]doctor.Distro{}
	for _, d := range doctor.Distros(ctx, sys, ask) {
		answers[d.Name] = d
	}
	var out []wslDistro
	for _, n := range names {
		d, asked := answers[n]
		d.Name = n
		out = append(out, wslDistro{d, asked})
	}
	return out
}

// wslStart does work, if there is any, and then asks the distros.
func wslStart(hwnd uintptr, working string, work func(sys doctor.System) string) {
	d := &wslDialog
	d.busy = true
	setText(control(hwnd, idMessage), working)
	for _, id := range []int{idWSLSetUp, idWSLRemove, idWSLAgain} {
		procEnableWindow.Call(control(hwnd, id), 0)
	}
	go func() {
		sys, note := doctor.Local(runtime.ConfigPathDefault()), ""
		if work != nil {
			note = work(sys)
		}
		ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
		defer cancel()
		distros := askDistros(ctx, sys)
		d.mu.Lock()
		d.next.distros, d.next.note = distros, note
		d.mu.Unlock()
		procPostMessageW.Call(hwnd, wmWSLDone, 0, 0)
	}()
}

// setUpDistro has the distro name use this agent, showing the user what
// changes there first. It returns what there is to say of it.
func setUpDistro(hwnd uintptr, sys doctor.System, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	d := doctor.Distros(ctx, sys, []string{name})[0]
	if !d.CanSetUp() {
		return name + ": " + oneLine(d.State()) + "."
	}
	var err error
	if d.NeedsRelay() {
		err = setUpRelay(ctx, hwnd, sys, name)
	} else {
		err = doctor.SetUpDistro(ctx, sys, name)
	}
	if errors.Is(err, errCancelled) {
		return name + ": left as it is."
	}
	if err != nil {
		return oneLine(err.Error())
	}
	ctx, cancel = context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	return name + ": " + oneLine(doctor.Distros(ctx, sys, []string{name})[0].State()) + ". Open a new shell in it."
}

func setUpRelay(ctx context.Context, hwnd uintptr, sys doctor.System, name string) error {
	c, err := wslsetup.Plan(ctx, sys, name, wslsetup.Options{})
	if err != nil {
		return err
	}
	what := "In " + name + ", sshush-wsl-relay goes to " + c.Home + "/.local/bin."
	if messageBoxOwned(hwnd, wslQuestion(what, c.RC, c.Diff()), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return errCancelled
	}
	// The time the user took does not count.
	ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	return c.Apply(ctx, sys)
}

// removeRelay undoes setUpRelay, after asking.
func removeRelay(hwnd uintptr, sys doctor.System, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	c, err := wslsetup.PlanRemoval(ctx, sys, name)
	if err != nil {
		return oneLine(err.Error())
	}
	what := "In " + name + ", " + c.Home + "/.local/bin/sshush-wsl-relay is stopped and removed."
	if messageBoxOwned(hwnd, wslQuestion(what, c.RC, c.Diff()), mbYesNo|windows.MB_ICONQUESTION) != idYes {
		return name + ": left as it is."
	}
	ctx, cancel = context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	if err := c.Remove(ctx, sys); err != nil {
		return oneLine(err.Error())
	}
	return name + " no longer uses this agent."
}

func wslProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	d := &wslDialog
	switch msg {
	case wmInitDialog:
		d.distros = nil
		themeWindow(hwnd)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idWSLList))
		wslStart(hwnd, "Asking the distros that run…", nil)
		return 0

	case wmWSLDone:
		keep := max(listSelection(control(hwnd, idWSLList)), 0)
		d.mu.Lock()
		d.distros, d.busy = d.next.distros, false
		note := d.next.note
		d.mu.Unlock()
		fillList(control(hwnd, idWSLList), wslRows(d.distros))
		procSendMessageW.Call(control(hwnd, idWSLList), lbSetCurSel, uintptr(min(keep, len(d.distros)-1)), 0)
		procEnableWindow.Call(control(hwnd, idWSLAgain), 1)
		if note == "" && len(d.distros) == 0 {
			note = "There are no WSL distros on this PC."
		}
		setText(control(hwnd, idMessage), note)
		wslSelected(hwnd)
		return 1

	case wmCtlColorStatic:
		if lParam == control(hwnd, idWSLDetail) {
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
		i := listSelection(control(hwnd, idWSLList))
		there := i >= 0 && i < len(d.distros)
		switch {
		case id == idWSLList && code == lbnSelChange:
			wslSelected(hwnd)
		case code != bnClicked:
		case id == idCancel: // also Esc and the close button
			if !d.busy {
				procEndDialog.Call(hwnd, idCancel)
			}
		case d.busy:
		case id == idWSLAgain:
			wslStart(hwnd, "Asking the distros that run…", nil)
		case id == idWSLSetUp && there:
			name := d.distros[i].Name
			wslStart(hwnd, "Looking into "+name+"…", func(sys doctor.System) string { return setUpDistro(hwnd, sys, name) })
		case id == idWSLRemove && there:
			name := d.distros[i].Name
			wslStart(hwnd, "Looking into "+name+"…", func(sys doctor.System) string { return removeRelay(hwnd, sys, name) })
		}
		return 1
	}
	return 0
}

// wslSelected shows the selected distro.
func wslSelected(hwnd uintptr) {
	d := &wslDialog
	i := listSelection(control(hwnd, idWSLList))
	text, setUp, remove := "", false, false
	if i >= 0 && i < len(d.distros) {
		text, setUp, remove = wslDetail(d.distros[i]), wslCanSetUp(d.distros[i]), wslCanRemove(d.distros[i])
	}
	setText(control(hwnd, idWSLDetail), text)
	procEnableWindow.Call(control(hwnd, idWSLSetUp), boolArg(!d.busy && setUp))
	procEnableWindow.Call(control(hwnd, idWSLRemove), boolArg(!d.busy && remove))
}
