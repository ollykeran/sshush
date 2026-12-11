// Package harden makes sshush's processes harder to read and to inject into
// for other programs of the same user: the daemon's (Process), and those of
// the programs that handle passphrases on their way to it (Client). It is no
// barrier to an administrator, nor to a program that had the process open
// before.
package harden

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcessMitigationPolicy = kernel32.NewProc("SetProcessMitigationPolicy")
	procSetErrorMode               = kernel32.NewProc("SetErrorMode")
	procWerAddExcludedApplication  = windows.NewLazySystemDLL("wer.dll").NewProc("WerAddExcludedApplication")
)

// PROCESS_MITIGATION_POLICY, and the flags of each policy that are set.
const (
	policyDynamicCode = 2
	policySignature   = 8
	policyImageLoad   = 10

	prohibitDynamicCode = 1
	microsoftSignedOnly = 1
	noRemoteImages      = 1
	noLowLabelImages    = 2

	semFailCriticalErrors = 0x0001
	semNoGPFaultErrorBox  = 0x0002
)

// mitigations are set one by one: a Windows without one still gets the rest.
var mitigations = []struct {
	policy uintptr
	flags  uint32
	name   string
}{
	{policyImageLoad, noRemoteImages | noLowLabelImages, "image load policy"},
	// Go generates no code at run time.
	{policyDynamicCode, prohibitDynamicCode, "dynamic code policy"},
	// What the daemon loads is all Windows' own.
	{policySignature, microsoftSignedOnly, "signature policy"},
}

// What the user's other programs may do to the process: see that it runs, wait
// for it, and end it ('sshush stop').
const userAccess = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE | windows.SYNCHRONIZE | windows.READ_CONTROL

// Process hardens this process, for the rest of its life. What could not be
// done is in the error, and the rest is done all the same.
func Process() error {
	var errs []error
	if !memdump {
		errs = append(errs, protect())
	}
	procSetErrorMode.Call(semFailCriticalErrors | semNoGPFaultErrorBox)
	errs = append(errs, excludeFromErrorReporting())
	for _, m := range mitigations {
		flags := m.flags
		if r, _, e := procSetProcessMitigationPolicy.Call(m.policy, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)); r == 0 {
			errs = append(errs, fmt.Errorf("%s: %w", m.name, e))
		}
	}
	return errors.Join(errs...)
}

// sddlFor is the access list of the process for the user sid, who may do
// access to it. An administrator is given no more than the user, as debug
// privilege, which is what lets one past it, is turned on deliberately. OW is
// there as an owner could otherwise rewrite the list.
func sddlFor(sid string, access uint32) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;%#x;;;OW)", access, sid, windows.READ_CONTROL)
}

// protect gives the process an access list that lets the user's other programs
// neither read its memory nor take its handles.
func protect() error { return protectWith(userAccess) }

// clientAccess is what the user's other programs may do to a client: as to
// the daemon, and what the program that ran it needs to wait for it (Git for
// Windows' runtime opens its children again by their pid).
const clientAccess = userAccess | windows.PROCESS_QUERY_INFORMATION

func protectWith(access uint32) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("protect the process: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddlFor(user.User.Sid.String(), access))
	if err != nil {
		return fmt.Errorf("protect the process: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("protect the process: %w", err)
	}
	err = windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("protect the process: %w", err)
	}
	return nil
}

// Client hardens the process of a program that handles secrets on their way
// to the daemon (the tray, the CLI, sshush-sign): as Process, but for the
// mitigation policies, which would keep out the DLLs a program with windows
// loads. What could not be done is in the error.
func Client() error {
	var errs []error
	if !memdump {
		errs = append(errs, protectWith(clientAccess))
	}
	procSetErrorMode.Call(semFailCriticalErrors | semNoGPFaultErrorBox)
	errs = append(errs, excludeFromErrorReporting())
	return errors.Join(errs...)
}

// excludeFromErrorReporting keeps Windows from writing the process's memory to
// a crash report. Windows keeps that by the program's file name, for the user.
func excludeFromErrorReporting() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(filepath.Base(exe))
	if err != nil {
		return err
	}
	if r, _, _ := procWerAddExcludedApplication.Call(uintptr(unsafe.Pointer(name)), 0); int32(r) < 0 {
		return fmt.Errorf("turn off crash reports: HRESULT 0x%08x", uint32(r))
	}
	return nil
}
