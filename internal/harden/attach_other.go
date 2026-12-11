//go:build !windows && !linux && !darwin

package harden

func denyAttach() error { return nil }
