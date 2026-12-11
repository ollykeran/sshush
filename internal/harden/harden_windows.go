// Package harden makes the daemon's process harder to read and to inject into
// for other programs of the same user. It is no barrier to an administrator,
// nor to a program that had the process open before.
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

// processSDDL is the access list of the process for the user sid. An
// administrator is given no more than the user, as debug privilege, which is
// what lets one past it, is turned on deliberately. OW is there as an owner
// could otherwise rewrite the list.
func processSDDL(sid string) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;%#x;;;OW)", userAccess, sid, windows.READ_CONTROL)
}

// protect gives the process an access list that lets the user's other programs
// neither read its memory nor take its handles.
func protect() error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("protect the process: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(processSDDL(user.User.Sid.String()))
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
