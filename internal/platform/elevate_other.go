//go:build !windows

package platform

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

// IsElevated is false off Windows, where nothing here needs it.
func IsElevated() bool { return false }

// RunElevated is an error off Windows.
func RunElevated(context.Context, string, ...string) error { return errors.ErrUnsupported }

// OpenConsole is an error off Windows.
func OpenConsole(bool, string, ...string) error { return errors.ErrUnsupported }

// HideWindow has no window to hide off Windows.
func HideWindow(cmd *exec.Cmd) { cmd.WaitDelay = time.Second }
