//go:build !windows

package wincng

// ReadStore reports [ErrUnsupported]: there is no Windows agent store here.
func ReadStore(path string) ([]Key, error) { return nil, ErrUnsupported }

// FindPageantKeys finds nothing: PuTTY's settings are Windows-only.
func FindPageantKeys() []PageantSource { return nil }
