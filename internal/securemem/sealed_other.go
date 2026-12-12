//go:build !windows && !linux

package securemem

func sealing() string { return SealNone }

func seal(secret []byte) (sealer, error) { return plain(secret), nil }
