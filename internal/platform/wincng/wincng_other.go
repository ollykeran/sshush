//go:build !windows

package wincng

import ssh "golang.org/x/crypto/ssh"

// ReadStore reports [ErrUnsupported]: there is no Windows agent store here.
func ReadStore(path string) ([]Key, error) { return nil, ErrUnsupported }

// FindPageantKeys finds nothing: PuTTY's settings are Windows-only.
func FindPageantKeys() []PageantSource { return nil }

// PuTTYSessions lists nothing off Windows.
func PuTTYSessions() []string { return nil }

// ReadPublic reports [ErrUnsupported]; see ReadStore.
func ReadPublic(string) ([]ssh.PublicKey, error) { return nil, ErrUnsupported }
