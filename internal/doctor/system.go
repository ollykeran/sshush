package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/pageant"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/sshushd"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/version"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	sshushruntime "github.com/ollykeran/sshush/internal/runtime"
)

// AgentInfo is what the agent said of itself.
type AgentInfo struct {
	// Err is why nothing usable answered.
	Err        error
	Backend    agent.Backend
	Version    string
	VersionErr error
	Keys       []*sshagent.Key
	KeysErr    error
	Pending    []agent.PendingKey
	// Memory is how it keeps secrets in memory, nil when it did not say.
	Memory *securemem.Info
	// Server is the process that serves the pipe, where that can be told.
	Server transport.Peer
}

// System is the machine the checks look at and the fixes change.
type System interface {
	OS() string
	Home() string
	Getenv(name string) string
	UserEnv(name string) (string, bool)
	MachineEnv(name string) (string, bool)
	SetUserEnv(name, value string) error
	ClearUserEnv(name string) error
	ReadFile(path string) ([]byte, error)
	Exists(path string) bool
	LookPath(name string) (string, error)
	// Output runs a program with stdin and returns what it wrote to stdout.
	Output(ctx context.Context, stdin, name string, args ...string) (string, error)

	// SSHush runs the sshush CLI, Console does so in a window of its own, and
	// RunElevated as administrator.
	SSHush(ctx context.Context, args ...string) error
	Console(elevated bool, args ...string) error
	RunElevated(ctx context.Context, args ...string) error
	IsElevated() bool

	Agent(socketPath string) AgentInfo
	// Sign has the agent sign with its key k.
	Sign(socketPath string, k *sshagent.Key) error
	// Login logs in over SSH with the agent's key to a temporary sshush server
	// on loopback, as 'sshush selftest --extended' does.
	Login(socketPath string) selftest.Check
	// Answers reports whether anything listens at path.
	Answers(path string) bool
	// DaemonPID is the process the pidfile names.
	DaemonPID() (int, bool)
	// UsePipe makes pipe the config's agent pipe, and points ssh at it.
	UsePipe(pipe string) error

	Service(name string) (platform.ServiceState, error)
	DisableService(name string) error
	// StoredKeys are the keys in the Windows ssh-agent's store.
	StoredKeys() ([]ssh.PublicKey, error)
	PageantOwner() (transport.Peer, bool)
	ClosePageant() error
	Checksum() (version.ChecksumResult, error)
	// Device reports whether keys in this kind of hardware (see package hw)
	// can be used, or why not.
	Device(kind string) error
}

// Local is this machine, with the config file at configPath.
func Local(configPath string) System { return local{configPath} }

type local struct{ configPath string }

func (local) OS() string { return goruntime.GOOS }

func (local) Home() string {
	home, _ := os.UserHomeDir()
	return home
}

func (local) Getenv(name string) string             { return os.Getenv(name) }
func (local) UserEnv(name string) (string, bool)    { return platform.UserEnv(name) }
func (local) MachineEnv(name string) (string, bool) { return platform.MachineEnv(name) }
func (local) SetUserEnv(name, value string) error   { return platform.SetUserEnv(name, value) }
func (local) ClearUserEnv(name string) error        { return platform.ClearUserEnv(name) }
func (local) ReadFile(path string) ([]byte, error)  { return os.ReadFile(path) }
func (local) LookPath(name string) (string, error)  { return exec.LookPath(name) }

func (local) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (local) Device(kind string) error { return hw.Available(kind) }

func (local) Output(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	platform.HideWindow(cmd)
	// wsl.exe's own messages are UTF-16 otherwise.
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.Output()
	return strings.ReplaceAll(string(out), "\x00", ""), err
}

// cliPath is the sshush CLI: this program, or the one beside it.
func cliPath() (string, error) {
	name := "sshush"
	if goruntime.GOOS == "windows" {
		name += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(self), name); fileExists(p) {
			return p, nil
		}
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("cannot find %s beside this program or on PATH", name)
	}
	return filepath.Abs(p)
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// args adds which config file to use to args.
func (l local) args(args []string) []string {
	if l.configPath == "" || !fileExists(l.configPath) {
		return args
	}
	path := l.configPath
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return append(args[:len(args):len(args)], "--config", path)
}

func (l local) SSHush(ctx context.Context, args ...string) error {
	exe, err := cliPath()
	if err != nil {
		return err
	}
	var said bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, append(l.args(args), "--no-color")...)
	platform.HideWindow(cmd)
	cmd.Stderr = &said
	if err := cmd.Run(); err != nil {
		text := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
			if strings.ContainsRune("│╭╮╰╯─", r) {
				return ' '
			}
			return r
		}, ansi.Strip(said.String()))), " ")
		if text == "" {
			return fmt.Errorf("sshush %s: %w", args[0], err)
		}
		return errors.New(text)
	}
	return nil
}

func (l local) Console(elevated bool, args ...string) error {
	exe, err := cliPath()
	if err != nil {
		return err
	}
	return platform.OpenConsole(elevated, exe, l.args(args)...)
}

func (l local) RunElevated(ctx context.Context, args ...string) error {
	exe, err := cliPath()
	if err != nil {
		return err
	}
	return platform.RunElevated(ctx, exe, args...)
}

func (local) IsElevated() bool { return platform.IsElevated() }

func (local) Agent(socketPath string) AgentInfo {
	s, err := agent.Open(socketPath)
	if err != nil {
		return AgentInfo{Err: err}
	}
	defer s.Close()
	info := AgentInfo{Server: s.Server()}
	if info.Backend, info.Err = s.Backend(); info.Err != nil {
		return info
	}
	info.Version, info.VersionErr = s.Version()
	info.Keys, info.KeysErr = s.List()
	if i, err := s.Info(); err == nil {
		info.Memory = i.Memory
	}
	if info.Backend.Mode != "vault" && info.Backend.SpeaksOps {
		info.Pending, _ = s.PendingKeys()
	}
	return info
}

func (local) Sign(socketPath string, k *sshagent.Key) error {
	s, err := agent.Open(socketPath)
	if err != nil {
		return err
	}
	defer s.Close()
	return selftest.Sign(s, k)
}

func (local) Login(socketPath string) selftest.Check { return selftest.Extended(socketPath) }

func (local) Answers(path string) bool {
	conn, err := transport.Dial(path)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (local) DaemonPID() (int, bool) { return sshushd.DaemonPID(sshushruntime.PidFilePath()) }

func (l local) UsePipe(pipe string) error {
	s, err := config.ReadCoreSettings(l.configPath)
	if err != nil {
		return err
	}
	old := s.SocketPath
	s.SocketPath = pipe
	if err := config.WriteCoreSettingsToPath(l.configPath, s); err != nil {
		return err
	}
	// Unset, the variable means Windows' own pipe, so it has to name this one.
	if err := platform.SetUserEnv("SSH_AUTH_SOCK", pipe); err != nil {
		return err
	}
	_, err = config.AlignAgentPipe(pipe, old)
	return err
}

func (local) Service(name string) (platform.ServiceState, error) { return platform.QueryService(name) }
func (local) DisableService(name string) error                   { return platform.DisableService(name) }
func (local) StoredKeys() ([]ssh.PublicKey, error)               { return wincng.ReadPublic(wincng.StorePath) }
func (local) ClosePageant() error                                { return pageant.Close() }
func (local) Checksum() (version.ChecksumResult, error)          { return version.VerifyBinaryChecksum() }

func (local) PageantOwner() (transport.Peer, bool) {
	pid, ok := pageant.OwnerPID()
	if !ok {
		return transport.Peer{}, false
	}
	return transport.PeerProcess(pid), true
}
