package tray

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/ollykeran/sshush/internal/utils"
	"golang.org/x/sys/windows"
)

// Items of the Add button's menu, and the list's Export item. They are
// commands, not controls, so they sit apart from the window's item IDs.
const (
	idMenuAddFile = 900 + iota
	idMenuImportWindows
	idMenuImportPageant
	idMenuExportPPK
	idMenuNotify
	idMenuConfirm
)

// addMenu drops the Add button's menu: a key file, or keys from another agent.
func (w *mainWindow) addMenu() {
	if !w.actions().Add {
		return
	}
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	item := func(id uint16, text string) {
		p, _ := windows.UTF16PtrFromString(text)
		procAppendMenuW.Call(menu, mfString, uintptr(id), uintptr(unsafe.Pointer(p)))
	}
	item(idMenuAddFile, "Key &file…")
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	item(idMenuImportWindows, "Import from the &Windows ssh-agent…")
	item(idMenuImportPageant, "Import from &PuTTY / Pageant…")
	var r [4]int32
	procGetWindowRect.Call(control(w.hwnd, idMainAdd), uintptr(unsafe.Pointer(&r)))
	cmd, _, _ := procTrackPopupMenu.Call(menu, tpmReturnCmd, uintptr(r[0]), uintptr(r[3]), 0, w.hwnd, 0)
	if cmd != 0 {
		w.command(uint16(cmd))
	}
}

// unlockKey asks for the selected key file's passphrase and gives the agent
// the decrypted key.
func (w *mainWindow) unlockKey() {
	sel := w.selected()
	if sel == nil || !w.actions().UnlockKey {
		return
	}
	id, socketPath := *sel, w.t.environment().SocketPath
	path := utils.LocalPath(id.Filepath)
	w.run("Waiting for the passphrase…", func() opResult {
		err := UnlockKey(socketPath, path, askKeyPassphrase)
		if errors.Is(err, errSkipped) {
			return opResult{}
		}
		return done("Unlocked "+identityName(id)+".", err)
	})
}

// importWindowsAgent imports the keys the Windows ssh-agent service holds.
// Only an administrator can read its store, so when the tray cannot, it
// offers to run the import in an elevated PowerShell instead.
func (w *mainWindow) importWindowsAgent() {
	if !w.actions().Add {
		return
	}
	hwnd, socketPath, inVault := w.hwnd, w.t.environment().SocketPath, w.state.isVault()
	w.run("Reading the Windows ssh-agent's keys…", func() opResult {
		var pass []byte
		if !inVault {
			var err error
			pass, err = askNewPassphraseFor(hwnd, "Import keys",
				"The keys are written to ~/.ssh as key files and added to key_paths. Choose a passphrase to protect the files with.", "Import")
			if errors.Is(err, errCancelled) {
				return opResult{}
			}
			if err != nil {
				return opResult{err: err}
			}
			defer clear(pass)
		}
		got, err := ImportWindowsAgent(socketPath, inVault, pass)
		if errors.Is(err, errNeedsAdmin) {
			return opResult{
				report: "Windows only lets administrators read the keys its ssh-agent keeps.\n\n" +
					"Open PowerShell as administrator to run 'sshush import windows-agent'?",
				reportFlags: mbIconInformation,
				onYes:       func() { runElevatedImport(hwnd) },
			}
		}
		if len(got) == 0 && err == nil {
			return opResult{status: "The Windows ssh-agent holds no keys."}
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Imported %s:\n", plural(len(got), "key"))
		for _, g := range got {
			fmt.Fprintf(&b, "\n%s  %s", g.Fingerprint, g.Comment)
		}
		if err != nil {
			fmt.Fprintf(&b, "\n\nNot imported:\n%s", err)
		}
		b.WriteString("\n\nThe keys are still in the Windows ssh-agent's store. Once you have checked them here, " +
			"stop that service so nothing uses it again: in PowerShell as administrator, " +
			"Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled")
		res := done(fmt.Sprintf("Imported %s from the Windows ssh-agent.", plural(len(got), "key")), nil)
		res.report, res.reportFlags = b.String(), mbIconInformation
		return res
	})
}

// runElevatedImport opens PowerShell as administrator running 'sshush
// import windows-agent', left open so its output can be read. Windows asks
// the user to allow it.
func runElevatedImport(owner uintptr) {
	exe := "sshush.exe"
	if self, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(self), "sshush.exe"); fileExists(p) {
			exe = p
		}
	}
	args := fmt.Sprintf(`-NoExit -Command "& '%s' import windows-agent"`, strings.ReplaceAll(exe, "'", "''"))
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString("powershell.exe")
	params, _ := windows.UTF16PtrFromString(args)
	if err := windows.ShellExecute(windows.Handle(owner), verb, file, params, nil, windows.SW_SHOWNORMAL); err != nil &&
		!errors.Is(err, windows.ERROR_CANCELLED) {
		messageBoxOwned(owner, "Could not open PowerShell as administrator: "+err.Error(), mbIconWarning)
	}
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// importPageant imports the .ppk files PuTTY's saved sessions and a Pageant
// started at logon use, after showing which.
func (w *mainWindow) importPageant() {
	if !w.actions().Add {
		return
	}
	paths, lines := pageantFiles()
	if len(paths) == 0 {
		messageBoxOwned(w.hwnd, "No .ppk files were found in PuTTY's saved sessions or a Pageant started at logon.\n\n"+
			"Use Add › Key file… to pick one: sshush reads .ppk files.", mbIconInformation)
		return
	}
	into := "added to key_paths and loaded"
	if w.state.isVault() {
		into = "stored in the vault"
	}
	text := fmt.Sprintf("Found %s:\n\n%s\n\nImport them? They are %s; you are asked for each one's passphrase.",
		plural(len(paths), ".ppk file"), strings.Join(lines, "\n"), into)
	if messageBoxOwned(w.hwnd, text, mbYesNo|mbIconInformation) != idYes {
		return
	}
	socketPath, inVault := w.t.environment().SocketPath, w.state.isVault()
	w.run("Importing…", func() opResult {
		n, err := ImportKeyFiles(socketPath, inVault, paths, askKeyPassphrase)
		if err != nil && n > 0 {
			err = fmt.Errorf("imported %s, but %w", plural(n, "key"), err)
		}
		return done(fmt.Sprintf("Imported %s from PuTTY.", plural(n, "key")), err)
	})
}

// exportPPK writes the selected key's file as a PuTTY .ppk, protected by a
// new passphrase.
func (w *mainWindow) exportPPK() {
	sel := w.selected()
	if sel == nil || !w.actions().ExportPPK {
		return
	}
	id, hwnd := *sel, w.hwnd
	src := utils.LocalPath(id.Filepath)
	w.run("Exporting…", func() opResult {
		suggested := strings.TrimSuffix(src, filepath.Ext(src)) + ".ppk"
		out, err := pickSaveFile(hwnd, suggested, "Export "+identityName(id)+" as",
			"PuTTY keys (*.ppk)\x00*.ppk\x00All files (*.*)\x00*.*\x00\x00", "ppk")
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		pass, err := askNewPassphraseFor(hwnd, "Export as PPK",
			"Choose a passphrase for the .ppk file. PuTTY and Pageant ask for it when they load the key.", "Export")
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		defer clear(pass)
		if err := ExportPPK(src, out, askKeyPassphrase, pass); err != nil {
			if errors.Is(err, errSkipped) {
				return opResult{}
			}
			return opResult{err: err}
		}
		return opResult{status: "Exported " + identityName(id) + " to " + utils.DisplayPath(out) + "."}
	})
}
