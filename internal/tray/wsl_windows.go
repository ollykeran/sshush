package tray

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/wslsetup"
	"golang.org/x/sys/windows"
)

const wmWSLDone = wmApp + 10 // the distros were asked, or one was changed

// wslState is the WSL category's. distros, busy and status belong to the
// window's thread; next, under mu, is what a goroutine hands it.
type wslState struct {
	distros []wslDistro
	busy    bool
	status  string

	mu   sync.Mutex
	next struct {
		distros []wslDistro
		note    string
	}
}

// osAskDistros asks the distros. A variable for tests: it runs wsl.exe.
var osAskDistros = askDistros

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

// askWSL asks the distros that run, unless they are being asked already.
func (w *mainWindow) askWSL() { w.startWSL("Asking the distros that run…", nil) }

// startWSL does work, if there is any, and then asks the distros, on another
// goroutine: the rest of the window can be used meanwhile.
func (w *mainWindow) startWSL(working string, work func(sys doctor.System) string) {
	d, hwnd, t := w.wsl, w.hwnd, w.t
	if d.busy {
		return
	}
	d.busy, d.status = true, working
	w.updateWSL()
	go func() {
		sys, note := doctor.Local(runtime.ConfigPathDefault()), ""
		if work != nil {
			note = work(sys)
			t.recheckSoon()
		}
		ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
		defer cancel()
		distros := osAskDistros(ctx, sys)
		d.mu.Lock()
		d.next.distros, d.next.note = distros, note
		d.mu.Unlock()
		procPostMessageW.Call(hwnd, wmWSLDone, 0, 0)
	}()
}

// wslDone shows what the distros said.
func (w *mainWindow) wslDone() {
	d, list := w.wsl, control(w.hwnd, idWSLList)
	name := ""
	if i := listSelection(list); i >= 0 && i < len(d.distros) {
		name = d.distros[i].Name
	}
	d.mu.Lock()
	d.distros, d.busy, d.status = d.next.distros, false, d.next.note
	d.mu.Unlock()
	fillList(list, wslRows(d.distros))
	keep := max(slices.IndexFunc(d.distros, func(x wslDistro) bool { return x.Name == name }), 0)
	if len(d.distros) > 0 {
		procSendMessageW.Call(list, lbSetCurSel, uintptr(keep), 0)
	} else if d.status == "" {
		d.status = "There are no WSL distros on this PC."
	}
	w.updateWSL()
	w.giveFocusBack(false)
}

// updateWSL shows the selected distro, and what can be done with it.
func (w *mainWindow) updateWSL() {
	d, list := w.wsl, control(w.hwnd, idWSLList)
	had, _, _ := procGetFocus.Call()
	text, setUp, remove := "", false, false
	if i := listSelection(list); i >= 0 && i < len(d.distros) {
		text, setUp, remove = wslDetail(d.distros[i]), wslCanSetUp(d.distros[i]), wslCanRemove(d.distros[i])
	}
	setText(control(w.hwnd, idWSLDetail), text)
	setText(control(w.hwnd, idWSLStatus), d.status)
	for id, on := range map[int]bool{idWSLAgain: true, idWSLSetUp: setUp, idWSLRemove: remove} {
		h := control(w.hwnd, id)
		on = on && !d.busy
		procEnableWindow.Call(h, boolArg(on))
		if had == h && !on { // what was pressed has the focus no more
			w.lostFocus = id
			procSendMessageW.Call(w.hwnd, wmNextDlgCtl, list, 1)
		}
	}
}

// wslCommand handles a notification from one of the category's controls,
// reporting whether it was one.
func (w *mainWindow) wslCommand(id, code uint16) bool {
	if id < idWSLList || id > idWSLAgain {
		return false
	}
	d, hwnd, i := w.wsl, w.hwnd, listSelection(control(w.hwnd, idWSLList))
	there := i >= 0 && i < len(d.distros)
	switch {
	case id == idWSLList && code == lbnSelChange:
		w.updateWSL()
	case code != bnClicked || d.busy:
	case id == idWSLAgain:
		w.askWSL()
	case id == idWSLSetUp && there:
		name := d.distros[i].Name
		w.startWSL("Looking into "+name+"…", func(sys doctor.System) string { return setUpDistro(hwnd, sys, name) })
	case id == idWSLRemove && there:
		name := d.distros[i].Name
		w.startWSL("Looking into "+name+"…", func(sys doctor.System) string { return removeRelay(hwnd, sys, name) })
	}
	return true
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
