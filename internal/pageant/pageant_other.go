//go:build !windows

package pageant

import (
	"context"
	"io"
	"net"

	sshagent "golang.org/x/crypto/ssh/agent"
)

// OwnerPID is never found off Windows, where there is no Pageant window.
func OwnerPID() (uint32, bool) { return 0, false }

// Serve does nothing off Windows: Pageant is a Windows thing.
func Serve(func(uint32) sshagent.Agent, io.Writer) Status { return Off }

// ServePipe does nothing off Windows.
func ServePipe(context.Context, func(net.Conn), io.Writer) <-chan struct{} { return nil }

// PipeServed is never so off Windows.
func PipeServed() bool { return false }

// Close has nothing to close off Windows.
func Close() error { return nil }
