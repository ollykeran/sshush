package platform

import (
	"golang.org/x/sys/windows"
)

// OpenURL opens an https page in the user's browser.
func OpenURL(url string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}
