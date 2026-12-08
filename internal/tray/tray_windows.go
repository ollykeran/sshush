package tray

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/systray"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/vaultops"
	"golang.org/x/sys/windows"
)

//go:embed icons/unreachable.ico
var iconUnreachable []byte

//go:embed icons/keys.ico
var iconKeys []byte

//go:embed icons/locked.ico
var iconLocked []byte

//go:embed icons/unlocked.ico
var iconUnlocked []byte

// flashFor is how long the icon shows that a key was used.
const flashFor = 400 * time.Millisecond

// Options are how the tray was started.
type Options struct {
	// OpenWindow opens the main window as well, as a launch from the Start
	// menu should; a start at sign-in leaves it closed.
	OpenWindow bool
	// KeyPaths are the config's key files, where a key in an agent that is
	// not a vault may have come from.
	KeyPaths []string
}

// Run shows the tray icon and blocks until the user picks Quit. Quitting the
// tray never touches the agent.
func Run(env vaultops.Env, opts Options) {
	t := &tray{env: env, kick: make(chan struct{}, 1), recheck: make(chan struct{}, 1),
		redraw: make(chan struct{}, 1), flashes: make(chan struct{}, 1), connects: make(chan struct{}, 1), wslAsks: make(chan struct{}, 1), updates: make(chan struct{}, 1),
		openOnReady: opts.OpenWindow, keyPaths: opts.KeyPaths,
		approvalKick: make(chan struct{}, 1)}
	refreshStartup()
	initTheme()
	systray.Run(t.ready, func() {})
}

type tray struct {
	// env is read through environment: switching the agent between a vault
	// and key files changes it while other goroutines use it.
	envMu     sync.RWMutex
	env       vaultops.Env
	kick      chan struct{}
	recheck   chan struct{} // see recheckSoon
	prompting atomic.Bool
	// openOnReady opens the main window once the icon is up.
	openOnReady bool
	keyPaths    []string
	policyMu    sync.Mutex
	notify      NotifyPolicy // under policyMu; see activity.go
	// lockNeedsRestart is set when the agent, an older one, must restart to
	// lock by itself; see autolock_windows.go.
	lockNeedsRestart atomic.Bool
	activity         activityLog
	// audited is what the last audit found; see hygiene_windows.go.
	audited atomic.Pointer[[]hygiene.Finding]
	// marked holds the keys the agent has marked to notify of; under policyMu.
	marked map[string]bool
	// approvals is what waits in the agent for the user; see approval.go.
	approvals    approvalQueue
	approvalKick chan struct{}
	// watched is set while the agent says itself when something happens; see
	// watch_windows.go.
	watched atomic.Bool
	redraw  chan struct{} // see redrawMenu
	flashes chan struct{} // see flash
	hotkeys hotkeys
	// settings is [tray] as it was last read, one reader at a time, and
	// sources what the Connections page lists because of it, and update
	// what the menu has.
	settingsMu sync.Mutex
	settings   atomic.Pointer[config.TrayConfig]
	connects   chan struct{} // see connectChanged
	sources    atomic.Pointer[connectSources]
	updates    chan struct{} // see updateChanged
	update     atomic.Pointer[string]
	// wslHosts is what the WSL distros' ssh configs have; see wslhosts_windows.go.
	wslHosts   atomic.Pointer[[]wslSource]
	wslAsks    chan struct{} // see askWSLHosts
	wslReprobe atomic.Bool
}

func (t *tray) ready() {
	systray.SetIcon(iconUnreachable)
	systray.SetTooltip("sshush")
	// A click on the icon opens the main window; the menu is on right-click.
	systray.SetOnTapped(t.openMain)
	go t.migrateAutoLock()
	t.startHotkeys()
	go t.answerApprovals()
	t.watchAgent()
	go t.watchUpdates()
	go t.watchFiles()
	go t.watchWSLHosts()
	if t.openOnReady {
		t.openMain()
	}
	views := make(chan View)
	if !t.environment().AgentUnmanaged {
		// A pipe changed before this version, or by hand, may have left
		// SSH_AUTH_SOCK or IdentityAgent naming sshush's other pipe.
		go config.AlignAgentPipe(t.environment().SocketPath, platform.SSHushPipeName)
	}
	go Poll(context.Background(), func() string { return t.environment().SocketPath }, !t.environment().AgentUnmanaged,
		func(unchanged time.Duration) time.Duration { return pollEvery(t.watched.Load(), unchanged) }, t.kick, views)
	found := make(chan problems)
	go t.watchDoctor(found)
	go func() {
		// One goroutine draws the icon and menu, whichever of the two changed.
		var last View
		drawn, bad := false, problems{}
		var unflash <-chan time.Time
		for {
			select {
			case v := <-views:
				if drawn && v.Icon != last.Icon {
					t.recheckSoon()
				}
				last, drawn = v, true
				notifyMainWindow()
			case n := <-found:
				if n == bad {
					continue
				}
				bad = n
			case <-t.redraw:
			case <-t.flashes:
				if drawn {
					systray.SetIcon(withDot(iconFor(last.Icon), flashed))
					unflash = time.After(flashFor)
				}
				continue
			case <-unflash:
				unflash = nil
				systray.SetIcon(iconOf(last, bad))
				continue
			}
			if drawn {
				t.render(last, bad)
			}
		}
	}()
}

// environment is the Env the tray's operations run in.
func (t *tray) environment() vaultops.Env {
	t.envMu.RLock()
	defer t.envMu.RUnlock()
	return t.env
}

// reloadEnv rebuilds the Env from the config file, after a change to it. The
// agent's pipe stays the one it serves now: see adoptConfigSocket.
func (t *tray) reloadEnv() error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	t.envMu.Lock()
	defer t.envMu.Unlock()
	t.env = vaultops.EnvFromConfig(cfg, t.env.SocketPath)
	return nil
}

// adoptConfigSocket rebuilds the Env from the config file with the pipe it
// names, which the tray then probes and starts the agent on. Call it only when
// no agent serves the old pipe. For an agent sshush runs, SSH_AUTH_SOCK and
// IdentityAgent that named the old pipe are pointed at the new one; aligned
// says which were, for the status line.
func (t *tray) adoptConfigSocket() (aligned []string, err error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	socketPath, err := runtime.SocketPathForSSHushGUI(cfg)
	if err != nil {
		return nil, err
	}
	t.envMu.Lock()
	old := t.env.SocketPath
	t.env = vaultops.EnvFromConfig(cfg, socketPath)
	unmanaged := t.env.AgentUnmanaged
	t.envMu.Unlock()
	t.refresh()
	if unmanaged {
		return nil, nil
	}
	aligned, err = config.AlignAgentPipe(socketPath, old, platform.SSHushPipeName)
	if err != nil {
		return aligned, fmt.Errorf("could not point ssh at the new pipe: %w", err)
	}
	return aligned, nil
}

// alignedNote is the status line's mention of what adoptConfigSocket changed.
func alignedNote(aligned []string) string {
	if len(aligned) == 0 {
		return ""
	}
	return " Updated " + strings.Join(aligned, " and ") + " to match; terminals already open keep the old pipe."
}

// refresh asks the poller to probe now rather than at its next tick.
func (t *tray) refresh() {
	select {
	case t.kick <- struct{}{}:
	default: // a probe is already pending
	}
}

// redrawMenu has the menu drawn again: something other than the agent changed.
func (t *tray) redrawMenu() {
	select {
	case t.redraw <- struct{}{}:
	default: // it will be
	}
}

// flash has the icon show that a key was used, where that is turned on.
func (t *tray) flash() {
	if !t.trayConfig().FlashOnUse {
		return
	}
	select {
	case t.flashes <- struct{}{}:
	default: // it is about to
	}
}

// iconOf is the icon for v, with a badge for any problem.
func iconOf(v View, bad problems) []byte {
	icon := iconFor(v.Icon)
	if bad != (problems{}) {
		icon = withDot(icon, badged)
	}
	return icon
}

// withDot is icon with what draw adds to it, if it can.
func withDot(icon []byte, draw func([]byte) ([]byte, error)) []byte {
	if b, err := draw(icon); err == nil {
		return b
	}
	return icon
}

// render rebuilds the whole menu: the agent and its keys, to read, and what is
// wanted quickly. Open is for everything else. The poller sends only changed Views, so this runs
// rarely and never under an open menu that is still accurate.
// Any problem puts a badge on the icon.
func (t *tray) render(v View, bad problems) {
	systray.SetIcon(iconOf(v, bad))
	systray.SetTooltip(problemTooltip(v.Tooltip, bad))
	systray.ResetMenu()

	if latest := t.newRelease(); latest != "" {
		onClick(systray.AddMenuItem("Update available: "+latest, "Get the new version of sshush"), t.getUpdate)
		systray.AddSeparator()
	}
	systray.AddMenuItem(v.Heading, "").Disable()
	if v.Status != "" {
		systray.AddMenuItem(v.Status, "").Disable()
	}
	for _, k := range v.Keys {
		systray.AddMenuItem("    "+k.Label, "").Disable()
	}
	systray.AddSeparator()
	t.addConnect()
	switch v.Icon {
	case IconUnlocked:
		onClick(systray.AddMenuItem("Lock now", "Lock the vault"), t.lockNow)
	case IconLocked:
		onClick(systray.AddMenuItem("Unlock…", "Unlock the vault"), t.unlockNow)
	}
	onClick(systray.AddMenuItem("Open sshush", "Manage the agent and its keys"), t.openMain)
	onClick(systray.AddMenuItem("Show log", "Show the agent's log beside the window"), t.openLog)
	onClick(systray.AddMenuItem("Info", "What sshush is doing, and where everything is"), t.openInfo)
	onClick(systray.AddMenuItem("Quit", "Close the tray; the agent keeps running"), systray.Quit)
}

// onClick runs f for each click on item. The goroutine ends when ResetMenu
// removes the item and closes its channel.
func onClick(item *systray.MenuItem, f func()) {
	go func() {
		for range item.ClickedCh {
			f()
		}
	}()
}

// errPromptOpen reports that an unlock prompt was already open.
var errPromptOpen = errors.New("tray: an unlock prompt is already open")

// promptUnlock unlocks the vault by quick unlock where that is on, or asks for
// its passphrase until that unlocks it or the user cancels, which returns
// errCancelled. The passphrase's dialog offers the
// recovery phrase instead, for a forgotten passphrase. A vault found already
// unlocked is not an error.
func (t *tray) promptUnlock() error {
	if !t.prompting.CompareAndSwap(false, true) {
		return errPromptOpen
	}
	defer t.prompting.Store(false)
	passphrase, why, err := t.unlockHello()
	if err != nil || !passphrase {
		return err
	}
	spec := inputSpec{
		title:      "Unlock vault",
		message:    "Enter the vault passphrase to unlock the sshush agent.",
		okLabel:    "Unlock",
		extraLabel: "Use &recovery phrase…",
		masked:     true,
		errText:    why,
	}
	for {
		pass, button, err := promptInput(mainWindowHwnd.Load(), spec)
		if err != nil {
			return err
		}
		switch button {
		case idCancel:
			return errCancelled
		case idExtra:
			return t.promptRecovery()
		}
		err = vaultops.UnlockPassphrase(t.environment(), pass)
		clear(pass)
		switch vaultops.CodeOf(err) {
		case vaultops.CodeWrongPassphrase:
			spec.errText = "Wrong passphrase. Try again."
			continue
		case vaultops.CodeNotLocked:
			return nil
		}
		return err
	}
}

// promptRecovery asks for the vault's recovery phrase until it unlocks the
// vault or the user cancels.
func (t *tray) promptRecovery() error {
	spec := inputSpec{
		title:   "Unlock with recovery phrase",
		message: "Enter the 24 words you were given when the vault was created, separated by spaces.",
		okLabel: "Unlock",
	}
	for {
		b, button, err := promptInput(mainWindowHwnd.Load(), spec)
		if err != nil {
			return err
		}
		if button != idOK {
			return errCancelled
		}
		phrase := strings.Join(strings.Fields(strings.ToLower(string(b))), " ")
		clear(b)
		err = vaultops.UnlockRecovery(t.environment(), phrase)
		switch {
		case err == nil, vaultops.CodeOf(err) == vaultops.CodeNotLocked:
			return nil
		case vaultops.CodeOf(err) == vaultops.CodeWrongPassphrase:
			spec.errText = "That phrase does not unlock this vault. Check each word."
			continue
		}
		return err
	}
}

// askNewPassphrase asks for a new vault passphrase and for it again, until
// the two match and are long enough, or the user cancels.
func askNewPassphrase(owner uintptr) ([]byte, error) {
	return askNewPassphraseFor(owner, "Create vault",
		"Choose a passphrase for the vault. You will type it to unlock your keys, so make it one you will remember.", "Create")
}

// askNewPassphraseFor is askNewPassphrase with its own title, opening
// message, and label for the button that confirms.
func askNewPassphraseFor(owner uintptr, title, message, doneLabel string) ([]byte, error) {
	first := inputSpec{title: title, message: message, okLabel: "Next", masked: true}
	for {
		pass, button, err := promptInput(owner, first)
		if err != nil {
			return nil, err
		}
		if button != idOK {
			return nil, errCancelled
		}
		if problem := newPassphraseProblem(pass, nil); problem != "" {
			clear(pass)
			first.errText = problem
			continue
		}
		confirm, button, err := promptInput(owner, inputSpec{
			title: title, message: "Type the passphrase again.", okLabel: doneLabel, masked: true,
		})
		if err != nil || button != idOK {
			clear(pass)
			if err == nil {
				err = errCancelled
			}
			return nil, err
		}
		problem := newPassphraseProblem(pass, confirm)
		clear(confirm)
		if problem == "" {
			return pass, nil
		}
		clear(pass)
		first.errText = problem
	}
}

// askKeyPassphrase prompts for a key file's passphrase in the unlock dialog.
func askKeyPassphrase(path string, wrong bool) ([]byte, error) {
	return promptPassphrase("Enter the passphrase for the key file "+filepath.Base(path)+".", wrong)
}

func selftestText(r selftest.Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%s:  %s\n", c.Name, c.Detail)
		if c.Hint != "" {
			fmt.Fprintf(&b, "        %s\n", c.Hint)
		}
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func selftestIcon(s selftest.Status) uint32 {
	switch s {
	case selftest.OK:
		return mbIconInformation
	case selftest.Warn:
		return mbIconWarning
	default:
		return mbIconError
	}
}

const (
	mbIconInformation = windows.MB_ICONINFORMATION
	mbIconWarning     = windows.MB_ICONWARNING
	mbIconError       = windows.MB_ICONERROR
)

func showError(text string) { messageBox(text, mbIconError) }

// messageBox shows text with flags, brought to the front: the tray has no
// window of its own for it to sit above.
func messageBox(text string, flags uint32) {
	osMessageBox(0, text, flags|windows.MB_SETFOREGROUND)
}

func iconFor(i Icon) []byte {
	switch i {
	case IconKeys:
		return iconKeys
	case IconLocked:
		return iconLocked
	case IconUnlocked:
		return iconUnlocked
	default:
		return iconUnreachable
	}
}
