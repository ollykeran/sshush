//go:build !windows

package hw

// system has no devices: they are used through Windows.
func system() Providers { return Providers{} }
