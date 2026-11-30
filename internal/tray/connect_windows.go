package tray

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"fyne.io/systray"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"golang.org/x/sys/windows"
)

// filesEvery is how often the config and the ssh config are looked at for
// changes.
const filesEvery = 5 * time.Second

// trayConfig is [tray] as it was last read.
func (t *tray) trayConfig() config.TrayConfig {
	if c := t.settings.Load(); c != nil {
		return *c
	}
	return config.TrayConfig{}
}

// readTrayConfig reads [tray] and does what it says, returning the hotkeys that
// cannot be had. A file that cannot be read changes nothing.
func (t *tray) readTrayConfig() (failed []string) {
	t.settingsMu.Lock()
	defer t.settingsMu.Unlock()
	c, err := config.ReadTray(runtime.ConfigPathDefault())
	if err != nil {
		return nil
	}
	if old := t.settings.Swap(&c); old == nil || old.HotkeyLock != c.HotkeyLock || old.HotkeyUnlock != c.HotkeyUnlock {
		failed = t.setHotkeys(c)
	}
	t.connectChanged()
	t.updateChanged()
	return failed
}

func sayHotkeys(failed []string) {
	if len(failed) > 0 {
		showToast("Another program has the hotkey " + strings.Join(failed, " and ") + ".")
	}
}

// connectChanged has the Connect menu worked out again.
func (t *tray) connectChanged() {
	select {
	case t.connects <- struct{}{}:
	default: // it will be
	}
}

// watchFiles keeps the tray up to date with the config and the ssh config for
// as long as it runs.
func (t *tray) watchFiles() {
	sayHotkeys(t.readTrayConfig())
	configPath := runtime.ConfigPathDefault()
	sshPath, sshErr := sshconfig.Path()
	var sshFiles []string
	configStamp, sshStamp := stamp(configPath), ""
	tick := time.NewTicker(filesEvery)
	for {
		select {
		case <-t.connects:
		case <-tick.C:
			if s := stamp(configPath); s != configStamp {
				configStamp = s
				sayHotkeys(t.readTrayConfig())
			}
			if sshStamp != "" && stamp(sshFiles...) == sshStamp {
				continue
			}
		}
		var hosts []sshconfig.Alias
		if sshErr == nil {
			hosts, sshFiles = sshconfig.Aliases(sshPath)
		}
		sshStamp = stamp(sshFiles...)
		var sessions []string
		if t.trayConfig().PuTTY {
			sessions = wincng.PuTTYSessions()
		}
		m := connectMenuOf(hosts, sessions, t.activity.recentHosts())
		if old := t.connect.Swap(&m); old == nil || !old.equal(m) {
			t.redrawMenu()
		}
	}
}

// stamp changes when one of the files does.
func stamp(paths ...string) string {
	b := "." // never ""
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			b += fmt.Sprintf("%s %d %d\n", p, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b
}

// addConnect adds the Connect menu, greyed when there is nothing to have in it.
func (t *tray) addConnect() {
	m := t.connect.Load()
	if m == nil {
		return // not worked out yet; the menu is drawn again once it is
	}
	if m.empty() {
		systray.AddMenuItem(connectEmpty, "").Disable()
		return
	}
	menu := systray.AddMenuItem("Connect", "Open ssh to a host in your ssh config")
	host := func(name string) {
		onClick(menu.AddSubMenuItem(menuText(name), ""), func() {
			start(connectCommand(t.trayConfig().Terminal, name, lookProgram))
		})
	}
	for _, name := range m.Recent {
		host(name)
	}
	if len(m.Recent) > 0 {
		menu.AddSeparator()
	}
	for _, name := range m.Hosts {
		host(name)
	}
	if len(m.PuTTY) > 0 && len(m.Hosts) > 0 {
		menu.AddSeparator()
	}
	for _, name := range m.PuTTY {
		onClick(menu.AddSubMenuItem("PuTTY: "+menuText(name), ""), func() { start(puttyCommand(name, lookProgram)) })
	}
	if m.More > 0 {
		menu.AddSubMenuItem(fmt.Sprintf("… and %d more", m.More), "").Disable()
	}
}

// menuText is s as a menu item, where & would mark a key.
func menuText(s string) string { return strings.ReplaceAll(s, "&", "&&") }

// start runs a command that opens a window of its own.
func start(args []string, err error) {
	if err == nil {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
		cmd.Dir, _ = os.UserHomeDir()
		if err = cmd.Start(); err == nil {
			err = cmd.Process.Release()
		}
	}
	if err != nil {
		showError("Could not connect: " + oneLine(err.Error()))
	}
}

// lookProgram finds a program: Windows' own where Windows has it, else on PATH
// or where it installs itself.
func lookProgram(name string) string {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32")
	var elsewhere []string
	switch strings.ToLower(name) {
	case "conhost.exe":
		return filepath.Join(system, name)
	case "ssh.exe":
		// Not one of Git's or the like, which cannot open the agent's pipe.
		if p := filepath.Join(system, "OpenSSH", name); fileExists(p) {
			return p
		}
	case "wt.exe":
		elsewhere = []string{filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WindowsApps", name)}
	case "putty.exe":
		elsewhere = []string{filepath.Join(os.Getenv("ProgramFiles"), "PuTTY", name), filepath.Join(os.Getenv("ProgramFiles(x86)"), "PuTTY", name)}
	}
	if p, err := exec.LookPath(name); err == nil && filepath.IsAbs(p) {
		return p
	}
	for _, p := range elsewhere {
		if _, err := os.Lstat(p); err == nil { // an app execution alias cannot be followed
			return p
		}
	}
	return ""
}
