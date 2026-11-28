//go:build !windows && !linux && !darwin

package transport

import "errors"

func socketPeerPID(int) (uint32, error) {
	return 0, errors.New("transport: cannot identify socket clients on this platform")
}

func processExe(uint32) string { return "" }

func processUser(uint32) string { return "" }
