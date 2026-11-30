//go:build !windows && !linux && !darwin

package transport

func parentLookup() func(uint32) uint32 { return func(uint32) uint32 { return 0 } }
