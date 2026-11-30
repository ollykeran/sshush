package autolock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// On Linux systemd-logind says when the session locks and when the computer
// is about to sleep, and whether the session is idle. Without it there is
// nothing to ask, and only max_unlocked holds.

const (
	login1        = "org.freedesktop.login1"
	login1Path    = "/org/freedesktop/login1"
	login1Manager = login1 + ".Manager"
	login1Session = login1 + ".Session"
)

var errNoSession = errors.New("there is no graphical login session to watch")

type source struct {
	mu      sync.Mutex
	conn    *dbus.Conn
	session dbus.ObjectPath
}

// NewSource watches this user's login session.
func NewSource() Source { return &source{} }

// Idle is how long logind has had the session as idle. That begins when the
// desktop says so, which is some time after the last input.
func (s *source) Idle() time.Duration {
	s.mu.Lock()
	conn, path := s.conn, s.session
	s.mu.Unlock()
	if conn == nil {
		return 0
	}
	obj := conn.Object(login1, path)
	hint, err := obj.GetProperty(login1Session + ".IdleHint")
	if idle, ok := hint.Value().(bool); err != nil || !ok || !idle {
		return 0
	}
	since, err := obj.GetProperty(login1Session + ".IdleSinceHint")
	us, ok := since.Value().(uint64)
	if err != nil || !ok || us == 0 {
		return 0
	}
	return max(time.Since(time.UnixMicro(int64(us))), 0)
}

func (s *source) Watch(ctx context.Context, event func(Event)) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	path, err := sessionPath(conn)
	if err != nil {
		return err
	}
	if err := conn.AddMatchSignal(dbus.WithMatchInterface(login1Session), dbus.WithMatchMember("Lock"), dbus.WithMatchObjectPath(path)); err != nil {
		return fmt.Errorf("ask to be told when the session locks: %w", err)
	}
	if err := conn.AddMatchSignal(dbus.WithMatchInterface(login1Manager), dbus.WithMatchMember("PrepareForSleep")); err != nil {
		return fmt.Errorf("ask to be told before sleep: %w", err)
	}
	// A desktop that locks by itself only sets LockedHint.
	if err := conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.DBus.Properties"), dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchObjectPath(path)); err != nil {
		return fmt.Errorf("ask to be told when the session locks: %w", err)
	}
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	s.mu.Lock()
	s.conn, s.session = conn, path
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.conn = nil
		s.mu.Unlock()
	}()
	// Holding this, sleep waits for what is done before it.
	inhibitor := inhibitSleep(conn)
	defer func() { closeFile(inhibitor) }()
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-signals:
			if !ok {
				return errors.New("the connection to logind closed")
			}
			switch sig.Name {
			case login1Session + ".Lock":
				event(SessionLock)
			case "org.freedesktop.DBus.Properties.PropertiesChanged":
				if lockedHint(sig.Body) {
					event(SessionLock)
				}
			case login1Manager + ".PrepareForSleep":
				if len(sig.Body) != 1 {
					continue
				}
				if about, _ := sig.Body[0].(bool); about {
					event(Suspend)
					closeFile(inhibitor)
					inhibitor = nil
				} else if inhibitor == nil {
					inhibitor = inhibitSleep(conn)
				}
			}
		}
	}
}

// lockedHint reports whether the body of a PropertiesChanged signal says that
// the session is now locked.
func lockedHint(body []any) bool {
	if len(body) < 2 {
		return false
	}
	changed, _ := body[1].(map[string]dbus.Variant)
	locked, _ := changed["LockedHint"].Value().(bool)
	return locked
}

// sessionPath is the session this process is in, or for a daemon that is in
// none, the user's display session.
func sessionPath(conn *dbus.Conn) (dbus.ObjectPath, error) {
	var path dbus.ObjectPath
	mgr := conn.Object(login1, login1Path)
	if mgr.Call(login1Manager+".GetSessionByPID", 0, uint32(os.Getpid())).Store(&path) == nil {
		return path, nil
	}
	if err := mgr.Call(login1Manager+".GetUser", 0, uint32(os.Getuid())).Store(&path); err != nil {
		return "", err
	}
	v, err := conn.Object(login1, path).GetProperty(login1 + ".User.Display")
	if err != nil {
		return "", err
	}
	if pair, ok := v.Value().([]any); ok && len(pair) == 2 {
		if p, ok := pair[1].(dbus.ObjectPath); ok && p != "/" && p != "" {
			return p, nil
		}
	}
	return "", errNoSession
}

// inhibitSleep has sleep wait until the file it returns is closed, or until
// logind has waited long enough. It returns nil where that is not allowed.
func inhibitSleep(conn *dbus.Conn) *os.File {
	var fd dbus.UnixFD
	err := conn.Object(login1, login1Path).Call(login1Manager+".Inhibit", 0, "sleep", "sshush", "lock the SSH agent", "delay").Store(&fd)
	if err != nil {
		return nil
	}
	return os.NewFile(uintptr(fd), "inhibitor")
}

func closeFile(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}
