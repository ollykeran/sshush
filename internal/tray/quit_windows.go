package tray

import (
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/sshushd"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// quitTimeout is how long a program asked to quit has before it is terminated.
// The tray and the agent both take less.
const quitTimeout = 3 * time.Second

// QuitAll stops the sshush programs that run from this program's folder, so
// that an installer can replace or remove their files: the tray and the agents
// are asked to quit first, the rest (an sshush.exe that relays for WSL) and
// whatever does not quit are terminated. Programs in other folders are left
// alone, and so are those that are not sshush's. It returns the names of those
// it could not stop, and leaves a note for ResumeAgent if it stopped an agent.
func QuitAll() (left []string, err error) {
	// As Windows names the program, not os.Executable, which keeps the
	// junction or symlink it was started through.
	self, err := imagePath(windows.GetCurrentProcessId())
	if err != nil {
		return nil, err
	}
	pids, err := programsIn(filepath.Dir(self))
	if err != nil {
		return nil, err
	}
	for pid, name := range pids {
		if !quitProcess(pid, name) {
			left = append(left, name)
		} else if strings.EqualFold(name, "sshushd.exe") {
			saveSetting(resumeValue, []byte{1})
		}
	}
	return left, nil
}

// resumeValue is the registry value that says QuitAll stopped an agent.
const resumeValue = "ResumeAgent"

// ResumeAgent starts the agent on socketPath if QuitAll stopped one, once: the
// new version's tray calls it after an upgrade. A vault is locked again then.
func ResumeAgent(socketPath string) error {
	if len(loadSetting(resumeValue)) == 0 {
		return nil
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue(resumeValue)
		_ = k.Close()
	}
	return StartAgent(socketPath)
}

// isOurs reports whether name is one of the programs an install has.
func isOurs(name string) bool {
	switch strings.ToLower(name) {
	case "sshush.exe", "sshushd.exe", "sshush-sign.exe", "sshush-tray.exe":
		return true
	}
	return false
}

// programsIn are the running sshush programs, other than this one, whose files
// are in dir itself, by process ID.
func programsIn(dir string) (map[uint32]string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	found := map[uint32]string{}
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == windows.GetCurrentProcessId() || !isOurs(windows.UTF16ToString(e.ExeFile[:])) {
			continue
		}
		path, err := imagePath(e.ProcessID)
		if err == nil && strings.EqualFold(filepath.Dir(path), dir) {
			found[e.ProcessID] = filepath.Base(path)
		}
	}
	return found, nil
}

// imagePath is the file the process pid runs.
func imagePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// quitProcess ends the process pid, of the program name, and reports whether it
// is gone.
func quitProcess(pid uint32, name string) bool {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	asked := false
	switch strings.ToLower(name) {
	case "sshush-tray.exe":
		asked = askTrayToQuit(pid)
	case "sshushd.exe":
		asked = sshushd.RequestStop(int(pid)) == nil
	}
	if asked && exited(h) {
		return true
	}
	// It may have gone by itself, in which case this fails.
	_ = windows.TerminateProcess(h, 1)
	return exited(h)
}

func exited(h windows.Handle) bool {
	r, err := windows.WaitForSingleObject(h, uint32(quitTimeout.Milliseconds()))
	return err == nil && r == windows.WAIT_OBJECT_0
}

// askTrayToQuit asks this logon session's tray to quit, as TakeOver does, if
// the process pid is in this session.
func askTrayToQuit(pid uint32) bool {
	var mine, theirs uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &mine) != nil ||
		windows.ProcessIdToSessionId(pid, &theirs) != nil || mine != theirs {
		return false
	}
	name, _ := windows.UTF16PtrFromString(quitEventName)
	quit, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(quit)
	return windows.SetEvent(quit) == nil
}
