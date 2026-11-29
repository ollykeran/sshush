//go:build !windows

package syncdir

func cloudAttributes(string) bool { return false }
