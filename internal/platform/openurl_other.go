//go:build !windows

package platform

import (
	"os/exec"
	goruntime "runtime"
)

// OpenURL opens an https page in the user's browser.
func OpenURL(url string) error {
	program := "xdg-open"
	if goruntime.GOOS == "darwin" {
		program = "open"
	}
	cmd := exec.Command(program, url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
