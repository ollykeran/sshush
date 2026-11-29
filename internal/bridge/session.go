package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hvsock"
	"github.com/ollykeran/sshush/internal/version"
)

// How connections get to Windows: [agent].windows_transport.
const (
	// TransportAuto is the first of the others that works, in this order.
	TransportAuto = "auto"
	// TransportVsock is a Hyper-V socket to the agent, under WSL2.
	TransportVsock = "vsock"
	// TransportMux is one sshush.exe that carries every connection.
	TransportMux = "mux"
	// TransportExec is an sshush.exe for each connection.
	TransportExec = "exec"
)

const (
	// openTimeout is how long the other side may take to open a connection: it
	// waits up to 2s for a pipe, and up to 5s for the agent's first answer.
	openTimeout = 10 * time.Second
	// vsockHello is how long the agent may take to say hello.
	vsockHello = 2 * time.Second
	// idleTimeout is how long a session with no connections stays. One that
	// stayed would keep sshush.exe in use, and so from being replaced.
	idleTimeout = 10 * time.Minute

	firstBackoff = time.Second
	maxBackoff   = 5 * time.Minute
)

// backoff spaces out tries at something that does not work.
type backoff struct {
	wait time.Duration
	next time.Time
}

func (b *backoff) ready() bool { return !time.Now().Before(b.next) }

func (b *backoff) failed() {
	b.wait = min(max(2*b.wait, firstBackoff), maxBackoff)
	b.next = time.Now().Add(b.wait)
}

func (b *backoff) worked() { *b = backoff{} }

// errNoSession is the error of open when there is nothing to open on, and a
// process of its own is to carry the connection.
var errNoSession = errors.New("bridge: no session")

// open opens a connection to the agent for c on the session there is, or on a
// new one.
func (w *Windows) open(ctx context.Context, c agent.Client) (*muxStream, error) {
	// A session can turn out to have died, which a new one puts right.
	for range 2 {
		m := w.current(ctx)
		if m == nil {
			break
		}
		s, err := m.open(c, openTimeout)
		if err == nil {
			return s, nil
		}
		if refused := refusedError(""); errors.As(err, &refused) {
			return nil, err
		}
		m.close()
	}
	return nil, errNoSession
}

// current is the session to open connections on, nil for none.
func (w *Windows) current(ctx context.Context) *mux {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session != nil && w.session.isClosed() {
		w.session = nil
	}
	if w.session != nil && (w.kind == TransportVsock || !w.tries(TransportVsock) || !w.vsock.ready()) {
		return w.session
	}
	// There is none, or one that a better may replace by now.
	if w.due(TransportVsock, &w.vsock) {
		if m, err := w.dialVsock(ctx); err == nil {
			w.vsock.worked()
			w.use(ctx, m, TransportVsock)
			return m
		}
		w.vsock.failed()
	}
	if w.session != nil {
		return w.session
	}
	if w.due(TransportMux, &w.mux) {
		m, err := w.startMux(ctx)
		if err == nil {
			w.mux.worked()
			w.use(ctx, m, TransportMux)
			return m
		}
		w.mux.failed()
		w.warn(fmt.Sprintf("%s cannot carry more than one connection (%v): using a process for each. Update sshush on Windows.", w.Path, err))
	}
	if w.tries(TransportExec) {
		w.setKind(TransportExec, "")
	} else {
		w.setKind("none", "")
	}
	return nil
}

// tries reports whether the transport kind is one to try.
func (w *Windows) tries(kind string) bool {
	switch w.Transport {
	case "", TransportAuto:
		return kind != TransportVsock || hvsock.Available()
	}
	return w.Transport == kind
}

// due reports whether to try the transport kind now. The only one there is to
// try is tried each time: there is nothing to use meanwhile.
func (w *Windows) due(kind string, b *backoff) bool {
	return w.tries(kind) && (b.ready() || w.Transport == kind)
}

// use makes m the session. w.sessionMu is held.
func (w *Windows) use(ctx context.Context, m *mux, kind string) {
	if w.session != nil {
		w.session.retire()
	}
	w.session = m
	m.closeWhenIdle(idleTimeout)
	context.AfterFunc(ctx, m.close)
	w.setKind(kind, m.peer.Version)
}

func me() Hello { return Hello{Version: version.Version} }

// dialVsock connects to the Hyper-V socket of the agent, which sshush.exe
// says how to. What it said holds until the agent restarts.
func (w *Windows) dialVsock(ctx context.Context) (*mux, error) {
	if w.info != nil {
		if m, err := connectVsock(*w.info); err == nil {
			return m, nil
		}
		w.info = nil
	}
	if !w.can(ctx, "--hvsock-info") {
		return nil, errors.New("bridge: sshush.exe has no Hyper-V socket")
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	said, err := w.command(ctx, "relay", "--hvsock-info", "--no-color").Output()
	if err != nil {
		return nil, err
	}
	info, err := hvsock.ParseInfo(said)
	if err != nil {
		return nil, err
	}
	m, err := connectVsock(info)
	if err != nil {
		return nil, err
	}
	w.info = &info
	return m, nil
}

func connectVsock(info hvsock.Info) (*mux, error) {
	conn, err := hvsock.Dial(info)
	if err != nil {
		return nil, err
	}
	return newMux(conn, me(), vsockHello, nil)
}

// process is the stdin and stdout of a running sshush.exe.
type process struct {
	io.Reader
	io.WriteCloser
	cmd    *exec.Cmd
	cancel context.CancelFunc
}

// Close has the process exit, by ending its input, and sees that it does.
func (p *process) Close() error {
	err := p.WriteCloser.Close()
	kill := time.AfterFunc(2*time.Second, p.cancel)
	go func() {
		_ = p.cmd.Wait()
		kill.Stop()
		p.cancel()
	}()
	return err
}

// startMux starts the sshush.exe that carries every connection.
func (w *Windows) startMux(ctx context.Context) (*mux, error) {
	if !w.can(ctx, "--mux") {
		return nil, errors.New("it does not know 'relay --mux'")
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := w.command(ctx, "relay", "--mux")
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	m, err := newMux(&process{out, in, cmd, cancel}, me(), startTimeout, nil)
	if err != nil {
		w.forgetAbilities()
	}
	return m, err
}

// warn has Warn say what, unless that is what it said last.
func (w *Windows) warn(what string) {
	if w.Warn != nil && w.warned != what {
		w.warned = what
		w.Warn(what)
	}
}

// Status is how the daemon in a distro reaches Windows, as it last was.
type Status struct {
	PID       int    `json:"pid"`
	Version   string `json:"version"`
	Transport string `json:"transport"`
	// Windows is the sshush version on Windows, "" when it did not say.
	Windows string `json:"windows,omitempty"`
}

// StatusPath is where the daemon that serves socketPath writes its [Status].
func StatusPath(socketPath string) string { return socketPath + ".relay.json" }

// ReadStatus reads the status file at path.
func ReadStatus(path string) (Status, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Status{}, err
	}
	var s Status
	if err := json.Unmarshal(data, &s); err != nil {
		return Status{}, fmt.Errorf("bridge: relay status: %w", err)
	}
	return s, nil
}

// setKind notes the transport in use. w.sessionMu is held.
func (w *Windows) setKind(kind, windows string) {
	s := Status{PID: os.Getpid(), Version: version.Version, Transport: kind, Windows: windows}
	w.kind = kind
	if w.StatusFile == "" || s == w.status {
		return
	}
	data, err := json.Marshal(s)
	if err != nil {
		return
	}
	// Renamed into place, as it can be read at any time.
	tmp := filepath.Join(filepath.Dir(w.StatusFile), "."+filepath.Base(w.StatusFile)+".tmp")
	if os.WriteFile(tmp, append(data, '\n'), 0o600) == nil && os.Rename(tmp, w.StatusFile) == nil {
		w.status = s
	}
}

// SetStatusFile sets StatusFile on one that may be in use already.
func (w *Windows) SetStatusFile(path string) {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	w.StatusFile = path
}

// Close ends the session and removes the status file.
func (w *Windows) Close() {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session != nil {
		w.session.close()
	}
	if w.StatusFile != "" {
		if s, err := ReadStatus(w.StatusFile); err == nil && s.PID == os.Getpid() {
			_ = os.Remove(w.StatusFile)
		}
	}
}

// SkewAdvice says what to do when the two sides are different versions, a
// line for each thing to know, and nothing when they are the same.
func SkewAdvice(here, windows, updateHere string) []string {
	if here == "" || windows == "" || here == windows {
		return nil
	}
	return []string{
		fmt.Sprintf("sshush here is %s and on Windows %s", strings.TrimSpace(here), strings.TrimSpace(windows)),
		"update here: " + updateHere,
		"update Windows: from the Microsoft Store, or unpack the zip from " + ReleasesURL,
	}
}

// ReleasesURL is where sshush is downloaded from.
const ReleasesURL = "https://github.com/ollykeran/sshush/releases/latest"
