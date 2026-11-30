package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hvsock"
	"github.com/ollykeran/sshush/internal/utils"
)

// windowsBinary is the sshush CLI's file name on Windows.
const windowsBinary = "sshush.exe"

// startTimeout bounds "sshush.exe start". It covers starting a Windows process
// from WSL and that process starting its daemon, which is quick once warm and
// can take seconds the first time an antivirus sees a new binary.
const startTimeout = 30 * time.Second

// Windows is the sshush installed on the Windows side of this WSL distro.
type Windows struct {
	// Path is sshush.exe as this side sees it, e.g. /mnt/c/Tools/sshush/sshush.exe.
	Path string

	// Transport is [agent].windows_transport; "" is TransportAuto.
	Transport string
	// StatusFile is where to keep a [Status], "" for nowhere.
	StatusFile string
	// Warn, if set, is told what the user should know of.
	Warn func(string)

	mu sync.Mutex
	// help is what "relay --help" said, which names what that sshush.exe can
	// do, and asked is when: it may since have been replaced.
	help  string
	asked time.Time

	sessionMu  sync.Mutex // held while a session is made
	session    *mux
	kind       string
	vsock, mux backoff
	info       *hvsock.Info
	status     Status
	warned     string
}

// helpFor is how long what sshush.exe said it can do is believed.
const helpFor = 10 * time.Minute

// can reports whether sshush.exe's relay takes flag, asking it the first
// time: one older than the flag refuses to run with it.
func (w *Windows) can(ctx context.Context, flag string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.help == "" || time.Since(w.asked) > helpFor {
		ctx, cancel := context.WithTimeout(ctx, startTimeout)
		defer cancel()
		help, _ := w.command(ctx, "relay", "--help").CombinedOutput()
		w.help, w.asked = string(help)+"\n", time.Now()
	}
	return strings.Contains(w.help, flag)
}

// forgetAbilities has can ask again: sshush.exe may have been replaced by
// another version.
func (w *Windows) forgetAbilities() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.help = ""
}

// Find locates sshush.exe. configured is [agent].windows_sshush; when it is
// empty the binary is looked up on PATH, which under WSL includes the Windows
// PATH unless that has been turned off.
func Find(configured string) (*Windows, error) {
	if configured != "" {
		path := utils.ExpandHomeDirectory(configured)
		if fi, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("[agent].windows_sshush: %w", err)
		} else if fi.IsDir() {
			return nil, fmt.Errorf("[agent].windows_sshush: %s is a directory; name %s itself", utils.DisplayPath(path), windowsBinary)
		}
		return &Windows{Path: path}, nil
	}
	path, err := exec.LookPath(windowsBinary)
	if err != nil {
		return nil, errors.New("cannot find " + windowsBinary + " on PATH: put sshush on the Windows PATH, or set [agent].windows_sshush to where it is as WSL sees it (/mnt/c/...)")
	}
	return &Windows{Path: path}, nil
}

// command prepares sshush.exe with args. It runs from the binary's own
// directory: a Windows process started from a Linux directory gets a
// \\wsl.localhost\... path as its working directory, which some of Windows
// refuses, and this one is known to be a Windows directory.
func (w *Windows) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, w.Path, args...)
	cmd.Dir = filepath.Dir(w.Path)
	return cmd
}

// Serve relays one agent connection to the Windows agent, and returns when
// either end is done or ctx is. It closes conn.
//
// The connection goes over the session there is, or an sshush.exe of its own
// (see [Windows.Transport]), and only once the client has said something. In
// the agent protocol the client always speaks first, so nothing is lost by
// waiting, and a great many connections never speak at all: "is something listening?" is
// asked by connecting and hanging up, and each of those would otherwise cost a
// Windows process started for nothing.
//
// A daemon that is not running on Windows makes the relay exit at once, so the
// client sees the connection close, the same as it would for a dead socket.
func (w *Windows) Serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	// A client that neither speaks nor leaves must not outlast the daemon.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	first := make([]byte, 4096)
	n, _ := conn.Read(first)
	if n == 0 {
		return
	}

	c := agent.ClientOf(conn).WithParents()
	c.Via, c.Remote = agent.ViaWSL, os.Getenv("WSL_DISTRO_NAME")
	stream, err := w.open(ctx, c)
	if err == nil {
		defer stream.Close()
		if _, err := stream.Write(first[:n]); err == nil {
			Relay(stream, conn, conn)
		}
		return
	}
	// Refused, there is nobody behind the relay, and a process of its own would
	// find the same. The client sees its connection close.
	if !errors.Is(err, errNoSession) || !w.tries(TransportExec) {
		return
	}
	w.serveExec(ctx, conn, c, first[:n])
}

// serveExec carries conn, which c has sent first on, with an sshush.exe of its
// own.
func (w *Windows) serveExec(ctx context.Context, conn net.Conn, c agent.Client, first []byte) {
	args := []string{"relay"}
	var preamble []byte
	if w.can(ctx, "--client-info") {
		args = append(args, "--client-info")
		preamble = EncodeClientInfo(c)
	}
	cmd := w.command(ctx, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	go func() {
		// The client hanging up closes the relay's stdin, which is what tells
		// the Windows process to exit.
		if _, err := stdin.Write(append(preamble, first...)); err == nil {
			_, _ = io.Copy(stdin, conn)
		}
		_ = stdin.Close()
	}()
	answered, _ := io.Copy(conn, stdout)
	// The relay has nothing more to say, so stop reading from the client too.
	_ = conn.Close()
	if err := cmd.Wait(); err != nil && answered == 0 && preamble != nil {
		w.forgetAbilities()
	}
}

// StartDaemon runs "sshush.exe start", which starts the Windows daemon if it is
// not running and is harmless if it is. A vault starts locked: start is given
// no input, so it skips its passphrase prompt, and the unlock is left to the
// caller, through the relay.
//
// On failure the error carries what sshush.exe printed, which is the only
// account of what went wrong on the other side.
func (w *Windows) StartDaemon(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	var output bytes.Buffer
	cmd := w.command(ctx, "start", "--no-color")
	cmd.Stdout = io.Discard // the SSH_AUTH_SOCK line, meant for a Windows shell
	cmd.Stderr = &output
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s start did not finish within %s", utils.DisplayPath(w.Path), startTimeout)
	}
	if said := tidy(output.String()); said != "" {
		return fmt.Errorf("%s start failed: %s", utils.DisplayPath(w.Path), said)
	}
	return fmt.Errorf("run %s start: %w", utils.DisplayPath(w.Path), err)
}

// helloTimeout bounds "sshush.exe unlock --hello", which waits for the user.
const helloTimeout = 2 * time.Minute

// UnlockHello runs "sshush.exe unlock --hello", which has Windows ask the
// user, on the Windows desktop. What it says goes to out.
func (w *Windows) UnlockHello(ctx context.Context, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	var output bytes.Buffer
	cmd := w.command(ctx, "unlock", "--hello", "--no-color")
	cmd.Stdout = io.Discard
	cmd.Stderr = &output
	err := cmd.Run()
	said := tidy(output.String())
	switch {
	case err == nil:
		fmt.Fprintln(out, said)
		return nil
	case said != "":
		return errors.New(said)
	}
	return fmt.Errorf("run %s unlock --hello: %w", utils.DisplayPath(w.Path), err)
}

// Diagnose runs one relay with nothing to say and returns what it printed, for
// explaining why the Windows agent is not answering: an sshush.exe too old to
// know the relay command says so here, as does one that finds no agent.
func (w *Windows) Diagnose(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	var output bytes.Buffer
	cmd := w.command(ctx, "relay", "--no-color")
	cmd.Stdout = io.Discard
	cmd.Stderr = &output
	_ = cmd.Run()
	return tidy(output.String())
}

// tidy reduces what sshush.exe printed to the words in it, on one line, so it
// can be quoted inside this side's own message. --no-color covers most of
// that, but not an error raised before flags are read, such as an unknown
// command, which arrives coloured and boxed.
func tidy(output string) string {
	var lines []string
	for _, line := range strings.Split(ansi.Strip(output), "\n") {
		if line = strings.Trim(line, " \t\r│╭╮╰╯─+|-"); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "; ")
}
