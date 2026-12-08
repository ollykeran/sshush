package tray

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"fyne.io/systray"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/mobaxterm"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"golang.org/x/sys/windows"
)

// filesEvery is how often the config, the ssh config and MobaXterm's are
// looked at for changes.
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
	old := t.settings.Swap(&c)
	if old == nil || old.HotkeyLock != c.HotkeyLock || old.HotkeyUnlock != c.HotkeyUnlock {
		failed = t.setHotkeys(c)
	}
	if old == nil || old.WSL != c.WSL {
		t.askWSLHosts()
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

// connectChanged has what the Connections page lists read again.
func (t *tray) connectChanged() {
	select {
	case t.connects <- struct{}{}:
	default: // it will be
	}
}

// connectSources is what the Connections page lists, as last read; nil until
// it has been.
func (t *tray) connectSources() *connectSources { return t.sources.Load() }

// watchFiles keeps the tray up to date with the config, the ssh config,
// PuTTY's and MobaXterm's sessions, and the hosts of WSL distros, for as long
// as it runs.
func (t *tray) watchFiles() {
	sayHotkeys(t.readTrayConfig())
	configPath := runtime.ConfigPathDefault()
	sshPath, sshErr := sshconfig.Path()
	var watched []string
	configStamp, filesStamp := stamp(configPath), ""
	tick := time.NewTicker(filesEvery)
	for {
		select {
		case <-t.connects:
		case <-tick.C:
			if s := stamp(configPath); s != configStamp {
				configStamp = s
				sayHotkeys(t.readTrayConfig())
			}
			if filesStamp != "" && stamp(watched...) == filesStamp {
				continue
			}
		}
		cfg := t.trayConfig()
		var src connectSources
		watched = nil
		if sshErr == nil {
			src.Windows, watched = sshconfig.Aliases(sshPath)
		}
		if cfg.PuTTY {
			src.PuTTY = wincng.PuTTYSessions()
		}
		if cfg.MobaXterm {
			if path := mobaIni(); path != "" {
				watched = append(watched, path)
				if data, err := os.ReadFile(path); err == nil {
					src.Moba = mobaxterm.Parse(data, mobaxterm.EnvNow())
				}
			}
		}
		if cfg.WSL {
			if w := t.wslHosts.Load(); w != nil {
				src.WSL = *w
			}
		}
		filesStamp = stamp(watched...)
		if old := t.sources.Swap(&src); old == nil || !old.equal(src) {
			notifyConnections()
		}
	}
}

// mobaIni is the MobaXterm.ini there is, or "".
func mobaIni() string {
	for _, p := range mobaxterm.Paths(os.Getenv("APPDATA"), lookProgram("mobaxterm.exe")) {
		if fileExists(p) {
			return p
		}
	}
	return ""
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

// addConnect adds the menu's way to the Connections page.
func (t *tray) addConnect() {
	onClick(systray.AddMenuItem("Connections…", "Open ssh to a host, or a saved session"), func() { t.openMainAt(pageConnections) })
}

// startCommand runs a command that opens a window of its own. It is not given
// the tray's standard handles, nor empty ones, which a console program such as
// conhost would pass on to what it runs; so not with os/exec.
func startCommand(args []string) error {
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return err
	}
	var dir *uint16
	if home, err := os.UserHomeDir(); err == nil {
		dir, _ = windows.UTF16PtrFromString(home)
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, line, nil, nil, false, windows.CREATE_NEW_CONSOLE|windows.CREATE_UNICODE_ENVIRONMENT, nil, dir, &si, &pi); err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

// osStart is startCommand; a variable for tests, which must not open windows.
var osStart = startCommand

// lookProgram finds a program: Windows' own where Windows has it, else on PATH
// or where it installs itself.
func lookProgram(name string) string {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32")
	var elsewhere []string
	switch strings.ToLower(name) {
	case "conhost.exe", "wsl.exe":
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
	case "mobaxterm.exe":
		elsewhere = []string{filepath.Join(os.Getenv("ProgramFiles(x86)"), "Mobatek", "MobaXterm", "MobaXterm.exe"), filepath.Join(os.Getenv("ProgramFiles"), "Mobatek", "MobaXterm", "MobaXterm.exe")}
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
