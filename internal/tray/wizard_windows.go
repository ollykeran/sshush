package tray

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/pageant"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/ollykeran/sshush/internal/winhello"
	"golang.org/x/sys/windows"
)

const (
	wmWizardDone = wmApp + 9 // what the wizard was doing finished
	wizardValue  = "WizardShown"
	// distroTimeout covers starting a stopped distro.
	distroTimeout = time.Minute
)

// wizard is the open wizard's state. It belongs to the wizard's thread, but
// for next, which a goroutine hands it under mu.
var wizard struct {
	sync.Mutex
	t       *tray
	page    int
	busy    bool
	offers  map[uint16]bool
	distros []string

	mu   sync.Mutex
	next func(hwnd uintptr) // what to do on the wizard's thread
}

var wizardDialogProc uintptr

// Not where it is declared: the procedure leads back to what uses it.
func init() { wizardDialogProc = windows.NewCallback(wizardProc) }

// wizardDue reports whether the wizard should come up by itself: the tray's
// window has never been open for this user, nor has the wizard.
func wizardDue() bool { return loadSetting(wizardValue) == nil && loadSetting(placementValue) == nil }

// wizard shows the setup wizard over the main window until it is closed.
func (w *mainWindow) wizard() {
	if w.busy || !w.leaveSettings() {
		return
	}
	saveSetting(wizardValue, []byte{1})
	w.run("Setting up…", func() opResult {
		wizard.Lock()
		defer wizard.Unlock()
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		wizard.t, wizard.page, wizard.busy, wizard.offers = w.t, wizFrom, false, nil
		wizard.distros = userDistros()
		if r, e := runTemplate(w.hwnd, wizardTemplate(), wizardDialogProc); r == -1 {
			return opResult{err: fmt.Errorf("could not open the setup: %w", e)}
		}
		w.t.recheckSoon()
		_ = w.t.reloadEnv()
		return opResult{after: func() {
			w.loadSettings()
			w.showAutoLock()
			w.showApproval()
		}}
	})
}

// wizardRun does work on another goroutine, with the wizard's buttons off, and
// then shows the status it returns and calls then, if any, on the wizard's
// thread.
func wizardRun(hwnd uintptr, working string, work func() (status string, then func(hwnd uintptr))) {
	if wizard.busy {
		return
	}
	wizard.busy = true
	setText(control(hwnd, idWizStatus), working)
	wizardEnable(hwnd)
	go func() {
		status, then := work()
		wizard.mu.Lock()
		wizard.next = func(hwnd uintptr) {
			wizard.busy = false
			setText(control(hwnd, idWizStatus), status)
			if then != nil {
				then(hwnd)
			}
			wizardEnable(hwnd)
		}
		wizard.mu.Unlock()
		procPostMessageW.Call(hwnd, wmWizardDone, 0, 0)
	}()
}

// wizardSay is a status for wizardRun with nothing to do after it.
func wizardSay(done string, err error) (string, func(uintptr)) {
	switch {
	case errors.Is(err, errCancelled), errors.Is(err, errSkipped), errors.Is(err, platform.ErrElevationDeclined):
		return "Cancelled.", nil
	case err != nil:
		return oneLine(describeLine(err)), nil
	}
	return done, nil
}

// wizardEnable turns the controls on that can be used now.
func wizardEnable(hwnd uintptr) {
	enable := func(id int, on bool) { procEnableWindow.Call(control(hwnd, id), boolArg(on && !wizard.busy)) }
	for _, id := range wizardPages[wizard.page].controls {
		enable(int(id), true)
	}
	for _, f := range wizardFixes {
		enable(int(f.control), wizard.offers[f.control])
	}
	enable(idWizSetUpDistro, listSelection(control(hwnd, idWizDistros)) >= 0)
	enable(idWizBack, wizard.page > 0)
	enable(idWizNext, true)
	enable(idCancel, true)
}

func wizardChecked(hwnd uintptr, id int) bool {
	r, _, _ := procSendMessageW.Call(control(hwnd, id), bmGetCheck, 0, 0)
	return r == 1
}

func wizardCheck(hwnd uintptr, id int, on bool) {
	procSendMessageW.Call(control(hwnd, id), bmSetCheck, boolArg(on), 0)
}

// wizardShow shows page.
func wizardShow(hwnd uintptr, page int) {
	wizard.page = page
	for i, p := range wizardPages {
		for _, id := range p.controls {
			show := uintptr(swHide)
			if i == page {
				show = swShow
			}
			procShowWindow.Call(control(hwnd, int(id)), show)
		}
	}
	if packaged() {
		procShowWindow.Call(control(hwnd, idWizUpdates), swHide) // the Store does that
	}
	p := wizardPages[page]
	setText(control(hwnd, idWizTitle), fmt.Sprintf("%s  (%d of %d)", p.title, page+1, len(wizardPages)))
	setText(control(hwnd, idWizBody), p.body)
	setText(control(hwnd, idWizStatus), "")
	next := "&Next >"
	if page == len(wizardPages)-1 {
		next = "&Finish"
	}
	setText(control(hwnd, idWizNext), next)
	wizardEnable(hwnd)
	switch page {
	case wizKeys:
		wizardKeysNote(hwnd)
	case wizDefault:
		wizardOffer(hwnd, "Looking…", nil)
	case wizWSL:
		if len(wizard.distros) == 0 {
			setText(control(hwnd, idWizStatus), "There are no WSL distros on this PC.")
		}
	}
}

func wizardSourcesOf(hwnd uintptr) wizardSources {
	return wizardSources{
		Service:     wizardChecked(hwnd, idWizFromService),
		Pageant:     wizardChecked(hwnd, idWizFromPageant),
		OnePassword: wizardChecked(hwnd, idWizFrom1Password),
		KeePassXC:   wizardChecked(hwnd, idWizFromKeePassXC),
		GitBash:     wizardChecked(hwnd, idWizFromGitBash),
	}
}

func wizardKeysNote(hwnd uintptr) {
	setText(control(hwnd, idWizKeysNote), keysNote(wizardSourcesOf(hwnd), wizardChecked(hwnd, idWizToVault)))
}

// findFacts looks at what is on the PC.
func findFacts() wizardFacts {
	var f wizardFacts
	if s, err := platform.QueryService(platform.OpenSSHAgentService); err == nil {
		f.ServiceInUse = s.Running || s.Automatic
	}
	stored, err := wincng.ReadPublic(wincng.StorePath)
	f.ServiceKeys = len(stored) > 0 || errors.Is(err, wincng.ErrAccessDenied)
	_, taken := pageant.OwnerPID()
	f.PageantRunning = taken && pageantHeldByOther()
	paths, _ := pageantFiles()
	f.PuTTYKeys = len(paths) > 0
	f.OnePassword = isDir(filepath.Join(os.Getenv("LOCALAPPDATA"), "1Password"))
	f.KeePassXC = isDir(filepath.Join(os.Getenv("ProgramFiles"), "KeePassXC")) || isDir(filepath.Join(os.Getenv("APPDATA"), "KeePassXC"))
	_, err = exec.LookPath("git")
	f.Git = err == nil
	return f
}

// fillCombo puts labels in a drop-down, with one selected.
func fillCombo(combo uintptr, labels []string, sel int) {
	procSendMessageW.Call(combo, cbResetContent, 0, 0)
	for _, l := range labels {
		p, _ := windows.UTF16PtrFromString(l)
		procSendMessageW.Call(combo, cbAddString, 0, uintptr(unsafe.Pointer(p)))
	}
	procSendMessageW.Call(combo, cbSetCurSel, uintptr(sel), 0)
}

func wizardInit(hwnd uintptr) {
	s := sourcesOf(findFacts())
	wizardCheck(hwnd, idWizFromService, s.Service)
	wizardCheck(hwnd, idWizFromPageant, s.Pageant)
	wizardCheck(hwnd, idWizFrom1Password, s.OnePassword)
	wizardCheck(hwnd, idWizFromKeePassXC, s.KeePassXC)
	wizardCheck(hwnd, idWizFromGitBash, s.GitBash)

	core, _ := config.ReadCoreSettings(runtime.ConfigPathDefault())
	wizardCheck(hwnd, idWizToVault, true)
	if core.AgentType == config.AgentTypeKeys && loadSetting(placementValue) != nil {
		// Run again by someone who chose key files: that stays chosen.
		wizardCheck(hwnd, idWizToVault, false)
		wizardCheck(hwnd, idWizToFiles, true)
	}
	fillList(control(hwnd, idWizDistros), wizard.distros)

	var modes, idles []string
	for _, m := range approvalModes {
		modes = append(modes, m.label)
	}
	for _, m := range idleChoices {
		idles = append(idles, idleLabel(m))
	}
	lock, _, _ := config.ReadLock(runtime.ConfigPathDefault())
	fillCombo(control(hwnd, idWizAsk), modes, approvalModeIndex(core.ApprovalMode))
	fillCombo(control(hwnd, idWizIdle), idles, idleIndex(lock.IdleMinutes))
	wizardCheck(hwnd, idWizLockSession, lock.OnSessionLock)
	wizardCheck(hwnd, idWizLockSleep, lock.OnSleep)
	app, _ := config.ReadTray(runtime.ConfigPathDefault())
	wizardCheck(hwnd, idWizUpdates, app.CheckUpdates)
	wizardShow(hwnd, wizFrom)
}

func wizardProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmInitDialog:
		themeWindow(hwnd)
		wizardInit(hwnd)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idWizNext))
		return 0

	case wmWizardDone:
		wizard.mu.Lock()
		next := wizard.next
		wizard.next = nil
		wizard.mu.Unlock()
		if next != nil {
			next(hwnd)
		}
		return 1

	case wmCtlColorStatic:
		if lParam == control(hwnd, idWizTestOut) {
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
		if id == idWizDistros && code == lbnSelChange {
			wizardEnable(hwnd)
			return 1
		}
		if code != bnClicked || wizard.busy {
			return 1
		}
		switch id {
		case idCancel: // also Esc and the close button
			procEndDialog.Call(hwnd, idCancel)
		case idWizBack:
			wizardShow(hwnd, max(wizard.page-1, 0))
		case idWizNext, idOK:
			wizardNext(hwnd)
		case idWizToVault, idWizToFiles:
			wizardKeysNote(hwnd)
		case idWizImport:
			wizardImport(hwnd)
		case idWizApply:
			wizardApply(hwnd)
		case idWizSetUpDistro:
			wizardDistro(hwnd)
		case idWizHello:
			wizardHello(hwnd)
		case idWizTest:
			wizardSelftest(hwnd)
		case idWizGitHub:
			ssh := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
			if !fileExists(ssh) {
				ssh = "ssh"
			}
			status, _ := wizardSay("GitHub answers in the window that opened.", platform.OpenConsole(false, ssh, "-T", "git@github.com"))
			setText(control(hwnd, idWizStatus), status)
		}
		return 1
	}
	return 0
}

// wizardNext goes on to the next page, saving the Security page's settings.
func wizardNext(hwnd uintptr) {
	switch wizard.page {
	case len(wizardPages) - 1:
		procEndDialog.Call(hwnd, idOK)
		return
	case wizSecurity:
		wizardSaveSecurity(hwnd)
		return
	}
	wizardShow(hwnd, wizard.page+1)
}

// wizardFix1 applies the fix of a doctor check, if it has one now.
func wizardFix1(t *tray, id string) error {
	o, err := t.doctorOptions()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), doctorFixTimeout)
	defer cancel()
	f, err := doctor.RunOne(ctx, o, id)
	if err != nil || f.Fix == nil {
		return err
	}
	return doctor.Apply(ctx, o.System, f)
}

// wizardImport makes the agent serve what was chosen, and brings the keys in.
func wizardImport(hwnd uintptr) {
	t, src, toVault := wizard.t, wizardSourcesOf(hwnd), wizardChecked(hwnd, idWizToVault)
	if t.environment().AgentUnmanaged {
		setText(control(hwnd, idWizStatus), "The config names another program's agent, so there is nowhere to import to. Change what the agent serves on the Settings tab first.")
		return
	}
	wizardRun(hwnd, "Importing…", func() (string, func(uintptr)) {
		if err := wizardAgent(t, hwnd, toVault); err != nil {
			return wizardSay("", err)
		}
		status, err := importFrom(t, hwnd, src, toVault)
		t.refresh()
		return wizardSay(status, err)
	})
}

// wizardAgent has the agent run, serving a vault or key files as chosen. The
// vault is created when there is none, and unlocked.
func wizardAgent(t *tray, hwnd uintptr, toVault bool) error {
	env := t.environment()
	if platform.WindowsAgentHoldsPipe(env.SocketPath) {
		q := "Windows' ssh-agent service holds the pipe sshush uses, so the agent cannot start. Stop and disable the service now? Its keys stay where they are, and can still be imported.\n\nWindows asks for an administrator."
		if messageBoxOwned(hwnd, q, mbYesNo|windows.MB_ICONQUESTION) != idYes {
			return errCancelled
		}
		if err := wizardFix1(t, "win.sshagent-service"); err != nil {
			return err
		}
	}
	probe := Probe(env.SocketPath)
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if !toVault {
		if cfg.IsVault() {
			return switchAgent(t, false, nil)
		}
		if probe.Err != nil {
			return StartAgent(env.SocketPath)
		}
		return nil
	}
	venv := vaultEnv(env)
	var pass []byte
	defer func() { clear(pass) }()
	if _, err := os.Stat(vault.ResolveToFile(utils.ExpandHomeDirectory(venv.VaultPath))); err != nil {
		if pass, err = askNewPassphrase(hwnd); err != nil {
			return err
		}
		res, err := vaultops.Init(venv, pass, vaultops.InitOptions{Recovery: true})
		if err != nil {
			return err
		}
		showRecoveryPhrase(hwnd, recoveryMessage(res.RecoveryFile), res.Mnemonic)
	}
	if !cfg.IsVault() {
		return switchAgent(t, true, pass)
	}
	if probe.Err != nil {
		if err := StartAgent(env.SocketPath); err != nil {
			return err
		}
		probe = Probe(env.SocketPath)
	}
	if probe.Err == nil && probe.Backend.Mode == "vault" && probe.Backend.VaultLocked {
		if pass != nil {
			return vaultops.UnlockPassphrase(t.environment(), pass)
		}
		return t.promptUnlock()
	}
	return nil
}

// importFrom imports the keys of the agents in src, and says what it did.
func importFrom(t *tray, hwnd uintptr, src wizardSources, toVault bool) (string, error) {
	socketPath := t.environment().SocketPath
	var said []string
	var errs []error
	if toVault {
		if cfg, err := LoadConfig(); err == nil && len(cfg.KeyPaths) > 0 {
			n, err := AddKeys(socketPath, cfg.KeyPaths, askKeyPassphrase)
			said = append(said, plural(n, "key file"))
			if !errors.Is(err, errSkipped) {
				errs = append(errs, err)
			}
		}
	}
	if src.Pageant {
		if paths, _ := pageantFiles(); len(paths) > 0 {
			n, err := ImportKeyFiles(socketPath, toVault, paths, askKeyPassphrase)
			said = append(said, plural(n, ".ppk file"))
			errs = append(errs, err)
		}
	}
	if src.Service {
		note, err := importService(t, hwnd, toVault)
		if note != "" {
			said = append(said, note)
		}
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		if len(said) > 0 {
			err = fmt.Errorf("imported %s, but %s", strings.Join(said, ", "), describeLine(err))
		}
		return "", err
	}
	if len(said) == 0 {
		return "The agent is running. There were no keys to import.", nil
	}
	return "Imported: " + strings.Join(said, ", ") + ".", nil
}

// importService imports the Windows ssh-agent's keys, in an administrator's
// PowerShell when only an administrator may read them.
func importService(t *tray, hwnd uintptr, toVault bool) (string, error) {
	var pass []byte
	stored, err := wincng.ReadPublic(wincng.StorePath)
	if errors.Is(err, wincng.ErrAccessDenied) {
		err := doctor.Local(runtime.ConfigPathDefault()).Console(true, "import", "windows-agent")
		return "the ssh-agent's keys, in the window that opened", err
	}
	if err != nil || len(stored) == 0 {
		return "", err
	}
	if !toVault {
		pass, err = askNewPassphraseFor(hwnd, "Import keys",
			"The ssh-agent's keys are written to ~/.ssh as key files. Choose a passphrase to protect the files with.", "Import")
		if err != nil {
			return "", err
		}
		defer clear(pass)
	}
	got, err := ImportWindowsAgent(t.environment().SocketPath, toVault, pass)
	return plural(len(got), "key") + " from the ssh-agent", err
}

// wizardOffer finds which of the Default page's choices there is a use for,
// and ticks those, after doing what comes first.
func wizardOffer(hwnd uintptr, working string, first func() error) {
	t := wizard.t
	wizardRun(hwnd, working, func() (string, func(uintptr)) {
		status := ""
		if first != nil {
			status, _ = wizardSay("Done.", first())
		}
		o, err := t.doctorOptions()
		if err != nil {
			return oneLine(err.Error()), nil
		}
		o.Background = true
		offers := wizardOffers(doctor.Run(context.Background(), o))
		if status == "" && len(offers) > 0 && !offers[idWizStopService] && !offers[idWizTakePageant] && !offers[idWizGitSSH] {
			status = "What is greyed out is right already."
		}
		return status, func(hwnd uintptr) {
			wizard.offers = offers
			for id, on := range offers {
				wizardCheck(hwnd, int(id), on)
			}
		}
	})
}

// wizardApply does what is ticked on the Default page.
func wizardApply(hwnd uintptr) {
	t := wizard.t
	var checks []string
	for _, f := range wizardFixes {
		if wizard.offers[f.control] && wizardChecked(hwnd, int(f.control)) {
			checks = append(checks, f.check)
		}
	}
	profile := wizardChecked(hwnd, idWizProfile)
	if len(checks) == 0 && !profile {
		setText(control(hwnd, idWizStatus), "Nothing is ticked.")
		return
	}
	wizardOffer(hwnd, "Applying…", func() error {
		var errs []error
		for _, id := range checks {
			err := wizardFix1(t, id)
			if errors.Is(err, platform.ErrElevationDeclined) {
				err = errors.New("the ssh-agent service was left as it is")
			}
			errs = append(errs, err)
		}
		if profile {
			errs = append(errs, config.AddPowerShellLine())
		}
		// Taking Pageant over restarts the agent.
		if s := Probe(t.environment().SocketPath); s.Err == nil && s.Backend.Mode == "vault" && s.Backend.VaultLocked {
			if err := t.promptUnlock(); err != nil && !errors.Is(err, errCancelled) {
				errs = append(errs, err)
			}
		}
		t.refresh()
		return errors.Join(errs...)
	})
}

// wizardDistro sets the selected distro up to use this agent, once it is known
// how sshush stands there.
func wizardDistro(hwnd uintptr) {
	i := listSelection(control(hwnd, idWizDistros))
	if i < 0 || i >= len(wizard.distros) {
		return
	}
	name := wizard.distros[i]
	wizardRun(hwnd, "Looking into "+name+"…", func() (string, func(uintptr)) {
		return setUpDistro(hwnd, doctor.Local(runtime.ConfigPathDefault()), name), nil
	})
}

// wizardSaveSecurity saves the Security page, and goes on once that worked.
func wizardSaveSecurity(hwnd uintptr) {
	t, path := wizard.t, runtime.ConfigPathDefault()
	ask, _, _ := procSendMessageW.Call(control(hwnd, idWizAsk), cbGetCurSel, 0, 0)
	idle, _, _ := procSendMessageW.Call(control(hwnd, idWizIdle), cbGetCurSel, 0, 0)
	session, sleep := wizardChecked(hwnd, idWizLockSession), wizardChecked(hwnd, idWizLockSleep)
	updates := wizardChecked(hwnd, idWizUpdates)
	wizardRun(hwnd, "Saving…", func() (string, func(uintptr)) {
		app, err := config.ReadTray(path)
		if err == nil && app.CheckUpdates != updates && !packaged() {
			app.CheckUpdates = updates
			err = config.WriteTrayToPath(path, app)
			t.readTrayConfig()
		}
		if err != nil {
			return oneLine(err.Error()), nil
		}
		old, _, err := config.ReadLock(path)
		if err != nil {
			return oneLine(err.Error()), nil
		}
		lock := withLockChoices(old, session, sleep, int(int32(idle)))
		if lock != old {
			if err := config.WriteLockToPath(path, lock); err != nil {
				return oneLine(err.Error()), nil
			}
		}
		core, err := config.ReadCoreSettings(path)
		if err != nil {
			return oneLine(err.Error()), nil
		}
		restart := false
		if i := int(int32(ask)); i >= 0 && i < len(approvalModes) && approvalModes[i].mode != core.ApprovalMode {
			core.ApprovalMode = approvalModes[i].mode
			if err := config.WriteCoreSettingsToPath(path, core); err != nil {
				return oneLine(err.Error()), nil
			}
			restart = true
		}
		if lock != old {
			if applied, err := applyLockPolicy(t.environment().SocketPath, lock); err != nil || !applied {
				restart = true
			}
		}
		status := ""
		managed := !t.environment().AgentUnmanaged
		if restart && managed && Probe(t.environment().SocketPath).Err == nil {
			if messageBoxOwned(hwnd, "Restart the agent now, so that this applies? A vault has to be unlocked again.", mbYesNo|windows.MB_ICONQUESTION) == idYes {
				if _, err := restartAgent(t); err != nil {
					status, _ = wizardSay("", err)
				}
			}
		}
		return "", func(hwnd uintptr) {
			wizardShow(hwnd, wizTest)
			if status != "" {
				setText(control(hwnd, idWizStatus), status)
			}
		}
	})
}

// wizardHello turns on unlocking with Windows Hello.
func wizardHello(hwnd uintptr) {
	t := wizard.t
	wizardRun(hwnd, "Setting up Windows Hello…", func() (string, func(uintptr)) {
		if s := Probe(t.environment().SocketPath); s.Err != nil || s.Backend.Mode != "vault" {
			return "Windows Hello unlocks a vault, and the agent does not serve one.", nil
		}
		if err := winhello.Available(); err != nil {
			return "Windows Hello is not set up on this PC.", nil
		}
		err := withCredential(hwnd, "Windows Hello", func(cred vault.Credential) error {
			return vaultops.EnableHello(t.environment(), cred, "hello")
		})
		return wizardSay("The vault now unlocks with Windows Hello.", err)
	})
}

// wizardSelftest runs the extended selftest and shows what it found.
func wizardSelftest(hwnd uintptr) {
	socketPath := wizard.t.environment().SocketPath
	wizardRun(hwnd, "Testing…", func() (string, func(uintptr)) {
		persisted, _ := platform.PersistedEnv("SSH_AUTH_SOCK")
		report := selftest.Run(socketPath, persisted, persisted)
		if last := report.Checks[len(report.Checks)-1]; last.Name == "sign" && last.Status == selftest.OK {
			report.Checks = append(report.Checks, selftest.Extended(socketPath))
		}
		text := strings.ReplaceAll(selftestText(report), "\n", "\r\n")
		return "", func(hwnd uintptr) { setText(control(hwnd, idWizTestOut), text) }
	})
}
