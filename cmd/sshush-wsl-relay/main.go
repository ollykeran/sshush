//go:build linux

// Command sshush-wsl-relay has ssh in a WSL distro use the agent of the sshush
// on Windows, with no sshush in the distro. "sshush wsl setup" on Windows puts
// it there. It is the relaying part of sshushd and nothing else.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/version"
)

const usage = `sshush-wsl-relay has ssh in this distro use the sshush agent on Windows.

  sshush-wsl-relay start    start the relay if it is not running, and print
                            the line that points ssh at it
  sshush-wsl-relay serve    be the relay, in the foreground
  sshush-wsl-relay stop     stop the relay
  sshush-wsl-relay status   say how the relay reaches Windows
  sshush-wsl-relay run ...  run sshush.exe on Windows
  sshush-wsl-relay version

Flags, before any arguments:
`

// startTimeout is how long a started relay may take to listen.
const startTimeout = 5 * time.Second

type options struct {
	socket, windows, transport, shell string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "sshush-wsl-relay: "+err.Error())
		os.Exit(1)
	}
}

func run(args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var o options
	fs := flag.NewFlagSet("sshush-wsl-relay", flag.ContinueOnError)
	fs.StringVar(&o.socket, "socket", filepath.Join(home, ".ssh", "sshush-windows.sock"), "the `socket` to serve ssh on")
	fs.StringVar(&o.windows, "windows-sshush", "", "`path` of sshush.exe, as WSL sees it (default: on PATH)")
	fs.StringVar(&o.transport, "transport", bridge.TransportAuto, "auto, vsock, mux or exec")
	fs.StringVar(&o.shell, "shell", "posix", "syntax of the line start prints: posix or fish")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if len(args) == 0 {
		fs.Usage()
		return errors.New("what to do is missing")
	}
	verb := args[0]
	if verb == "-h" || verb == "--help" || verb == "help" {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return nil
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	switch o.transport {
	case bridge.TransportAuto, bridge.TransportVsock, bridge.TransportMux, bridge.TransportExec:
	default:
		return fmt.Errorf("there is no transport %q", o.transport)
	}
	if o.socket, err = filepath.Abs(o.socket); err != nil {
		return err
	}
	if verb != "run" && fs.NArg() > 0 {
		return fmt.Errorf("%s takes no arguments", verb)
	}
	switch verb {
	case "start":
		return start(o)
	case "serve":
		return serve(o)
	case "stop":
		return stop(o)
	case "status":
		return status(o)
	case "run":
		return runWindows(o, fs.Args())
	case "version", "--version":
		fmt.Println("sshush-wsl-relay " + version.Version)
		return nil
	}
	return fmt.Errorf("%q is not something it does; see sshush-wsl-relay help", verb)
}

func find(o options) (*bridge.Windows, error) {
	if o.windows != "" {
		if _, err := os.Stat(o.windows); err != nil {
			return nil, fmt.Errorf("cannot find sshush.exe: %w; run 'sshush wsl setup' on Windows again", err)
		}
	}
	w, err := bridge.Find(o.windows)
	if err != nil {
		return nil, errors.New("cannot find sshush.exe on PATH; run 'sshush wsl setup' on Windows again")
	}
	w.Transport = o.transport
	return w, nil
}

// listens reports whether something listens on the socket.
func listens(socket string) bool {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// start prints its line first, as a shell that starts must get its variable
// whatever else goes wrong.
func start(o options) error {
	quoted := "'" + strings.ReplaceAll(o.socket, "'", `'\''`) + "'"
	if o.shell == "fish" {
		quoted = "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(o.socket) + "'"
		fmt.Println("set -gx SSH_AUTH_SOCK " + quoted)
	} else {
		fmt.Println("export SSH_AUTH_SOCK=" + quoted)
	}
	if listens(o.socket) {
		return nil
	}
	w, err := find(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(o.socket), 0o700); err != nil {
		return err
	}
	// Shells that start together start one relay.
	lock, err := os.OpenFile(o.socket+".lock", os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	if listens(o.socket) {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logFile, err := os.OpenFile(o.socket+".log", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.Command(self, "serve", "--socket", o.socket, "--windows-sshush", o.windows, "--transport", o.transport)
	cmd.Dir = "/"
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.After(startTimeout)
	for !listens(o.socket) {
		select {
		case <-exited:
			said, _ := os.ReadFile(logFile.Name())
			return fmt.Errorf("the relay did not start: %s", strings.TrimSpace(string(said)))
		case <-deadline:
			return errors.New("the relay did not start in time")
		case <-time.After(5 * time.Millisecond):
		}
	}
	// Nothing on Windows answers until sshush runs there.
	if !answers(o.socket) {
		return w.StartDaemon(context.Background())
	}
	return nil
}

func answers(socket string) bool {
	s, err := agent.Open(socket)
	if err != nil {
		return false
	}
	defer s.Close()
	_, err = s.Backend()
	return err == nil
}

func serve(o options) error {
	w, err := find(o)
	if err != nil {
		return err
	}
	w.Warn = func(what string) { fmt.Fprintln(os.Stderr, what) }
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	signal.Ignore(syscall.SIGHUP)
	syscall.Umask(0o077)
	defer w.Close()
	return agent.ListenAndHandle(ctx, o.socket, func(conn net.Conn) { w.Serve(ctx, conn) },
		agent.WithReady(func() { w.SetStatusFile(bridge.StatusPath(o.socket)) }))
}

// running is the process that serves the socket, 0 for none. The socket says,
// and not a file, so that it cannot be a process that has since gone.
func running(socket string) (pid int, err error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return 0, nil
	}
	defer conn.Close()
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	// Replaced by a newer one, the program's path ends in " (deleted)".
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
	if err != nil {
		return 0, err
	}
	if filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != "sshush-wsl-relay" {
		return 0, fmt.Errorf("%s is served by %s", socket, exe)
	}
	return int(cred.Pid), nil
}

func stop(o options) error {
	pid, err := running(o.socket)
	if err != nil || pid == 0 {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for deadline := time.Now().Add(startTimeout); listens(o.socket); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return errors.New("the relay did not stop in time")
		}
	}
	return nil
}

func status(o options) error {
	pid, err := running(o.socket)
	if err != nil {
		return err
	}
	if pid == 0 {
		return errors.New("the relay is not running; 'sshush-wsl-relay start' starts it")
	}
	if !answers(o.socket) {
		return errors.New("the relay runs, and the sshush agent on Windows does not answer")
	}
	s, err := bridge.ReadStatus(bridge.StatusPath(o.socket))
	if err != nil {
		return err
	}
	fmt.Printf("relaying to Windows by %s\n", s.Transport)
	for _, line := range bridge.SkewAdvice(s.Version, s.Windows, "on Windows, 'sshush wsl setup "+os.Getenv("WSL_DISTRO_NAME")+"'") {
		fmt.Println(line)
	}
	return nil
}

func runWindows(o options, args []string) error {
	w, err := find(o)
	if err != nil {
		return err
	}
	cmd := exec.Command(w.Path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
