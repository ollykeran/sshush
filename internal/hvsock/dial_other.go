//go:build !linux

package hvsock

import (
	"errors"
	"io"
)

// Available reports whether there is a vsock to the host here.
func Available() bool { return false }

// Dial is only on Linux, in WSL.
func Dial(Info) (io.ReadWriteCloser, error) {
	return nil, errors.New("hvsock: there is no vsock here")
}
