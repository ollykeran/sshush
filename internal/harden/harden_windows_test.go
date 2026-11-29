package harden

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"github.com/ollykeran/sshush/internal/winhello"
	"golang.org/x/sys/windows"
)

// The hardening cannot be taken back, so it is done to a child: this test
// binary, run again.
const childEnv = "SSHUSH_HARDEN_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		child()
		return
	}
	os.Exit(m.Run())
}

// child hardens itself, says what is in force, and waits to be ended.
func child() {
	// Not Process: crash reports are turned off by file name, and this one's
	// would stay behind in the registry.
	err := protect()
	for _, m := range mitigations {
		flags := m.flags
		if r, _, e := procSetProcessMitigationPolicy.Call(m.policy, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)); r == 0 {
			err = errors.Join(err, e)
		}
	}
	get := kernel32.NewProc("GetProcessMitigationPolicy")
	for _, m := range mitigations {
		var flags uint32
		r, _, e := get.Call(uintptr(windows.CurrentProcess()), m.policy, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags))
		if r == 0 || flags&m.flags != m.flags {
			err = errors.Join(err, fmt.Errorf("%s is %#x: %v", m.name, flags, e))
		}
	}
	// The Windows Runtime still works under them: the daemon asks Hello.
	if e := winhello.Available(); e != nil && !errors.Is(e, winhello.ErrUnavailable) {
		err = errors.Join(err, e)
	}
	// And so do callbacks, which the hidden windows are made of.
	cb := windows.NewCallback(func(hwnd, lParam uintptr) uintptr { return 0 })
	_ = windows.EnumWindows(cb, nil)
	if err != nil {
		fmt.Println(strings.ReplaceAll(err.Error(), "\n", "; "))
	} else {
		fmt.Println("ok")
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func TestProcess(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close(); _ = cmd.Wait() }()
	line, _ := bufio.NewReader(out).ReadString('\n')
	if strings.TrimSpace(line) != "ok" {
		t.Fatalf("child: %q", line)
	}
	open := func(access uint32) error {
		h, err := windows.OpenProcess(access, false, uint32(cmd.Process.Pid))
		if err == nil {
			_ = windows.CloseHandle(h)
		}
		return err
	}
	for _, access := range []uint32{windows.PROCESS_VM_READ, windows.PROCESS_VM_WRITE, windows.PROCESS_DUP_HANDLE,
		windows.PROCESS_CREATE_THREAD, windows.WRITE_DAC, windows.PROCESS_QUERY_INFORMATION} {
		err := open(access)
		if debugPrivilege() && err == nil {
			continue // which is what lets an administrator past it
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("access %#x: %v, want it denied", access, err)
		}
	}
	for _, access := range []uint32{windows.PROCESS_QUERY_LIMITED_INFORMATION, windows.SYNCHRONIZE, windows.PROCESS_TERMINATE} {
		if err := open(access); err != nil {
			t.Errorf("access %#x: %v", access, err)
		}
	}
}

// debugPrivilege reports whether SeDebugPrivilege is on in this process.
func debugPrivilege() bool {
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeDebugPrivilege")
	if windows.LookupPrivilegeValue(nil, name, &luid) != nil {
		return false
	}
	token := windows.GetCurrentProcessToken()
	buf := make([]byte, 4096)
	var n uint32
	if windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], uint32(len(buf)), &n) != nil {
		return false
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).AllPrivileges() {
		if p.Luid == luid {
			return p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0
		}
	}
	return false
}
