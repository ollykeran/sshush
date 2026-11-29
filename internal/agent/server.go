package agent

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/transport"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrAlreadyRunning reports that another process is already listening on the
// socket. [ListenAndServe] returns it wrapped for display; use errors.Is.
var ErrAlreadyRunning = errors.New("agent: already running on socket")

// errStyled wraps an error with a styled message for display; Unwrap() preserves errors.Is.
type errStyled struct {
	err    error
	styled string
}

func (e *errStyled) Error() string { return e.styled }
func (e *errStyled) Unwrap() error { return e.err }

// Option configures optional ListenAndServe behavior.
type Option func(*options)

type options struct {
	ready func()
}

// WithReady registers a callback invoked once the listener is accepting
// connections, before ListenAndServe blocks in its accept loop.
func WithReady(fn func()) Option {
	return func(o *options) { o.ready = fn }
}

// ListenAndServe serves the SSH agent protocol at socketPath — a Unix socket, or
// on Windows a named pipe (see package transport) — until ctx is cancelled, handing every accepted connection to keyring. Because
// all connections share the one keyring, agent state is per-process rather than
// per-connection.
//
// It returns [ErrAlreadyRunning] when something is already listening on the path,
// and replaces a stale socket file otherwise. Cancelling ctx closes the listener, so a
// normal shutdown also returns a non-nil error.
func ListenAndServe(ctx context.Context, socketPath string, keyring sshagent.ExtendedAgent, opts ...Option) error {
	return ListenAndHandle(ctx, socketPath, func(conn net.Conn) {
		ServeClient(keyring, conn, ClientOf(conn), nil)
	}, opts...)
}

// ListenAndHandle is [ListenAndServe] for a caller that answers connections
// some other way than from a keyring in this process: handle is run in its own
// goroutine for each accepted connection, and owns it.
func ListenAndHandle(ctx context.Context, socketPath string, handle func(net.Conn), opts ...Option) error {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	conn, err := transport.Dial(socketPath)
	if err == nil {
		conn.Close()
		return &errStyled{err: ErrAlreadyRunning, styled: style.Err(ErrAlreadyRunning.Error())}
	}
	// A pipe some other account got to first is not ours to replace, and
	// listening on its name would only fail with "access is denied", which
	// says nothing about why. Say what is actually in the way.
	if errors.Is(err, transport.ErrForeignPipe) {
		return fmt.Errorf("agent: cannot listen on %s: %w", socketPath, err)
	}
	listener, err := transport.Listen(socketPath)
	if err != nil {
		return fmt.Errorf("agent: listen on %s: %w", socketPath, err)
	}
	defer listener.Close()

	if o.ready != nil {
		o.ready()
	}

	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("agent: accept connection: %w", err)
		}
		go handle(conn)
	}
}
