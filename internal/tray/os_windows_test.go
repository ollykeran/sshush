package tray

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"unicode/utf16"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"golang.org/x/sys/windows"
)

// forbidOS makes asking the user outside the tray's own windows, and leaving
// anything on their PC, a panic that names the call: a test that gets there by
// accident fails, rather than waiting for an answer nobody gives. isUserInput
// stays, as it is what refuses a click that is not the user's, and so does the
// clock.
func forbidOS() {
	no := func(what string) { panic("tray test: unexpected " + what + "; stub it") }
	osMessageBox = func(_ uintptr, text string, _ uint32) int { no("message box: " + text); return 0 }
	osOpenFile = func(*openFileName) (bool, uintptr) { no("Open dialog"); return false, 0 }
	osSaveFile = func(*openFileName) (bool, uintptr) { no("Save dialog"); return false, 0 }
	osBrowseFolder = func(uintptr, string) (string, error) { no("folder picker"); return "", nil }
	osShellExecute = func(windows.Handle, *uint16, *uint16, *uint16, *uint16, int32) error {
		no("ShellExecute")
		return nil
	}
	osToast = func(text string) { no("notification: " + text) }
	osCopy = func(string) error { no("copy"); return nil }
	osCopySecret = func(string) error { no("copy of a secret"); return nil }
	osHelloAvailable = func() error { no("question about Windows Hello"); return nil }
	// A beep is what the dialogs do, not a mistake, so it is only kept quiet.
	osBeep = func() {}
	sendApproval = func(string, agent.ApprovalAnswer) error { no("answer to the agent"); return nil }
}

// stub sets *v to f until the test ends.
func stub[T any](t *testing.T, v *T, f T) {
	t.Helper()
	old := *v
	*v = f
	t.Cleanup(func() { *v = old })
}

// choose has a file dialog answer with path.
func choose(path string) func(*openFileName) (bool, uintptr) {
	return func(ofn *openFileName) (bool, uintptr) {
		copy(unsafe.Slice(ofn.file, ofn.maxFile), append(utf16.Encode([]rune(path)), 0, 0))
		return true, 0
	}
}

func TestFileDialogs(t *testing.T) {
	const path = `C:\keys\id_ed25519`
	pickers := map[string]func() (string, error){
		"key files":      func() (string, error) { got, err := pickKeyFiles(); return filepath.Join(got...), err },
		"vault":          func() (string, error) { return pickVaultFile(0) },
		"certificate":    func() (string, error) { return pickCertificate(0) },
		"save key":       func() (string, error) { return pickSavePath(0, `C:\none\suggested`) },
		"vault backup":   func() (string, error) { return pickVaultBackup(0, `C:\none\suggested`) },
		"vault location": func() (string, error) { return pickVaultLocation(0, `C:\none\suggested`) },
	}
	both := func(t *testing.T, f func(*openFileName) (bool, uintptr)) {
		stub(t, &osOpenFile, f)
		stub(t, &osSaveFile, f)
	}
	for name, pick := range pickers {
		t.Run(name, func(t *testing.T) {
			both(t, choose(path))
			if got, err := pick(); got != path || err != nil {
				t.Errorf("chosen: %q, %v", got, err)
			}
			both(t, func(*openFileName) (bool, uintptr) { return false, 0 })
			if _, err := pick(); !errors.Is(err, errCancelled) {
				t.Errorf("closed: %v", err)
			}
			both(t, func(*openFileName) (bool, uintptr) { return false, 0x3003 })
			if _, err := pick(); err == nil || errors.Is(err, errCancelled) {
				t.Errorf("failed: %v", err)
			}
		})
	}
}

func TestMessageBoxes(t *testing.T) {
	type shown struct {
		owner uintptr
		text  string
		flags uint32
	}
	var got []shown
	stub(t, &osMessageBox, func(owner uintptr, text string, flags uint32) int {
		got = append(got, shown{owner, text, flags})
		return idYes
	})
	if messageBoxOwned(7, "sure?", mbYesNo) != idYes {
		t.Error("the answer was lost")
	}
	showError("broken")
	want := []shown{{7, "sure?", mbYesNo}, {0, "broken", mbIconError | windows.MB_SETFOREGROUND}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
