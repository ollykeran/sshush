//go:build !windows && !linux && !darwin

package securemem

func zeroWired([]byte) {}
