//go:build !windows

package hvsock

import (
	"context"
	"errors"
	"net"
)

// Serve is only on Windows.
func Serve(context.Context, uint32, string, string, func(net.Conn), func()) error {
	return errors.New("hvsock: Hyper-V sockets are only on Windows")
}
