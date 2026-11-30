package platform

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procShellExecuteExW = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	hwnd       uintptr
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    uintptr
	idList     uintptr
	class      *uint16
	keyClass   uintptr
	hotKey     uint32
	icon       uintptr
	process    windows.Handle
}

// IsElevated reports whether this process runs as administrator.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// RunElevated runs exe as administrator, with no window, once Windows has
// asked the user to allow it, and waits for it to exit. What it prints is not
// seen: a process cannot read the output of one above it.
func RunElevated(ctx context.Context, exe string, args ...string) error {
	process, err := shellExecute("runas", exe, windows.ComposeCommandLine(args), windows.SW_HIDE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	for {
		event, err := windows.WaitForSingleObject(process, 100)
		if err != nil {
			return err
		}
		if event != uint32(windows.WAIT_TIMEOUT) {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("it failed as administrator (exit code %d)", code)
	}
	return nil
}

// OpenConsole runs a command in a new PowerShell window, as administrator when
// elevated says so, and leaves the window open for the user to read and
// answer. It does not wait for it.
func OpenConsole(elevated bool, exe string, args ...string) error {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	command := "& " + quote(exe)
	for _, a := range args {
		command += " " + quote(a)
	}
	verb := "open"
	if elevated {
		verb = "runas"
	}
	process, err := shellExecute(verb, "powershell.exe", `-NoProfile -NoExit -Command "`+command+`"`, windows.SW_SHOWNORMAL)
	if err != nil {
		return err
	}
	return windows.CloseHandle(process)
}

func shellExecute(verb, file, params string, show int32) (windows.Handle, error) {
	const noCloseProcess, noAsync = 0x40, 0x100
	info := shellExecuteInfo{mask: noCloseProcess | noAsync, show: show}
	info.size = uint32(unsafe.Sizeof(info))
	for _, s := range []struct {
		to   **uint16
		from string
	}{{&info.verb, verb}, {&info.file, file}, {&info.parameters, params}} {
		p, err := windows.UTF16PtrFromString(s.from)
		if err != nil {
			return 0, err
		}
		*s.to = p
	}
	if r, _, err := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, ErrElevationDeclined
		}
		return 0, err
	}
	if info.process == 0 {
		return 0, fmt.Errorf("could not start %s", file)
	}
	return info.process, nil
}

// HideWindow keeps cmd, a console program, from opening a console window when
// this process has none.
func HideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.WaitDelay = time.Second
}
