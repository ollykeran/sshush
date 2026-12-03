package tray

import (
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/clipboard"
	"github.com/ollykeran/sshush/internal/winhello"
	"golang.org/x/sys/windows"
)

// What the tray has Windows show, open or keep, and what it asks of the user
// outside its own windows. They are variables so that tests can answer
// instead; nothing else sets them.
var (
	osMessageBox     = messageBoxW
	osOpenFile       = getOpenFileName
	osSaveFile       = getSaveFileName
	osBrowseFolder   = browseForFolder
	osShellExecute   = windows.ShellExecute
	osToast          = notifyIconToast
	osCopy           = clipboard.Copy
	osCopySecret     = clipboard.CopySecret
	osHelloAvailable = winhello.Available
	osBeep           = exclamationBeep

	sendApproval = approval.Answer
	approvalNow  = time.Now
	// isUserInput decides whether an approval is the user's. A test that
	// replaces it says nothing about that: TestApprovalRefusesSentClicks,
	// which does not, is the one that does.
	isUserInput = userInput
	// What userInput goes by, for tests that press things in the dialog.
	osInputIsUsers = inputIsUsers
	osForeground   = foregroundWindow
)

// exclamationBeep plays the sound Windows makes for a warning, when a dialog
// opens to ask or says something is wrong.
func exclamationBeep() { procMessageBeep.Call(mbIconExclamation) }

func messageBoxW(owner uintptr, text string, flags uint32) int {
	title, _ := windows.UTF16PtrFromString("sshush")
	body, _ := windows.UTF16PtrFromString(text)
	r, _, _ := procMessageBoxW.Call(owner, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), uintptr(flags))
	return int(r)
}

// getOpenFileName shows the Open dialog. When it does not return true, code is
// why it failed, or 0 if the user closed it.
func getOpenFileName(ofn *openFileName) (ok bool, code uintptr) {
	return fileDialog(procGetOpenFileNameW, ofn)
}

// getSaveFileName is getOpenFileName for the Save dialog.
func getSaveFileName(ofn *openFileName) (ok bool, code uintptr) {
	return fileDialog(procGetSaveFileNameW, ofn)
}

func fileDialog(proc *windows.LazyProc, ofn *openFileName) (ok bool, code uintptr) {
	if r, _, _ := proc.Call(uintptr(unsafe.Pointer(ofn))); r != 0 {
		return true, 0
	}
	code, _, _ = procCommDlgExtendedError.Call()
	return false, code
}
