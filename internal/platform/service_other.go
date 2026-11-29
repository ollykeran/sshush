//go:build !windows

package platform

import "errors"

// WindowsServiceRunning is false off Windows, where there are no such services.
func WindowsServiceRunning(string) bool { return false }

// QueryService finds no service off Windows.
func QueryService(string) (ServiceState, error) { return ServiceState{}, nil }

// DisableService is an error off Windows, where there are no such services.
func DisableService(string) error { return errors.ErrUnsupported }
