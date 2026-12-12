package doctor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/version"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

const (
	pipe     = `\\.\pipe\openssh-ssh-agent`
	gitExe   = `C:\Program Files\Git\cmd\git.exe`
	gitsSSH  = `C:\Program Files\Git\usr\bin\ssh.exe`
	winSSH   = `C:\Windows\System32\OpenSSH\ssh.exe`
	cygSock  = `C:\Users\me\.config\sshush\cygwin-agent.sock`
	settings = `C:\Users\me\AppData\Roaming\Code\User\settings.json`
)

// fake is a machine made up for a test. The zero value of everything is a
// Windows PC with nothing on it.
type fake struct {
	os                 string
	env, user, machine map[string]string
	files              map[string]string
	programs           map[string]string
	git                map[string]string // key -> "scope\tvalue"
	agent              AgentInfo
	answers            map[string]bool
	service            platform.ServiceState
	stored             []ssh.PublicKey
	storedErr          error
	pageant            *transport.Peer
	daemonPID          int
	checksum           version.ChecksumResult
	checksumErr        error
	signErr            error
	login              selftest.Check
	noDevice           string
	running, probe     string // what wsl.exe says
	elevated           bool
	did                []string
}

func (f *fake) note(parts ...string) { f.did = append(f.did, strings.Join(parts, " ")) }

func (f *fake) OS() string {
	if f.os == "" {
		return "windows"
	}
	return f.os
}
func (f *fake) Home() string              { return "/home/me" }
func (f *fake) Getenv(name string) string { return f.env[name] }
func (f *fake) UserEnv(name string) (string, bool) {
	v, ok := f.user[name]
	return v, ok
}
func (f *fake) MachineEnv(name string) (string, bool) {
	v, ok := f.machine[name]
	return v, ok
}
func (f *fake) SetUserEnv(name, value string) error { f.note("setenv", name, value); return nil }
func (f *fake) ClearUserEnv(name string) error      { f.note("clearenv", name); return nil }
func (f *fake) ReadFile(path string) ([]byte, error) {
	if s, ok := f.files[filepath.ToSlash(path)]; ok {
		return []byte(s), nil
	}
	return nil, os.ErrNotExist
}
func (f *fake) Exists(path string) bool {
	_, ok := f.files[path]
	return ok
}
func (f *fake) LookPath(name string) (string, error) {
	if p, ok := f.programs[name]; ok {
		return p, nil
	}
	return "", os.ErrNotExist
}
func (f *fake) Output(_ context.Context, stdin, name string, args ...string) (string, error) {
	switch {
	case name == "wsl.exe" && args[0] == "--list":
		return f.running, nil
	case name == "wsl.exe":
		return f.probe, nil
	case slices.Contains(args, "--get"):
		if v, ok := f.git[args[len(args)-1]]; ok {
			return v + "\n", nil
		}
		return "", errors.New("exit status 1")
	}
	f.note(append([]string{"git"}, args...)...)
	return "", nil
}
func (f *fake) SSHush(_ context.Context, args ...string) error {
	f.note(append([]string{"sshush"}, args...)...)
	return nil
}
func (f *fake) Console(elevated bool, args ...string) error {
	f.note(append([]string{"console"}, args...)...)
	return nil
}
func (f *fake) RunElevated(_ context.Context, args ...string) error {
	f.note(append([]string{"elevated"}, args...)...)
	return nil
}
func (f *fake) IsElevated() bool                 { return f.elevated }
func (f *fake) Agent(string) AgentInfo           { return f.agent }
func (f *fake) Sign(string, *sshagent.Key) error { return f.signErr }
func (f *fake) Login(string) selftest.Check {
	if f.login == (selftest.Check{}) {
		return selftest.Check{Name: "ssh", Detail: "logged in to 127.0.0.1:2222 with me  ✓", Status: selftest.OK}
	}
	return f.login
}
func (f *fake) Answers(path string) bool                      { return f.answers[path] }
func (f *fake) DaemonPID() (int, bool)                        { return f.daemonPID, f.daemonPID != 0 }
func (f *fake) UsePipe(p string) error                        { f.note("pipe", p); return nil }
func (f *fake) Service(string) (platform.ServiceState, error) { return f.service, nil }
func (f *fake) DisableService(name string) error              { f.note("disable", name); return nil }
func (f *fake) StoredKeys() ([]ssh.PublicKey, error)          { return f.stored, f.storedErr }
func (f *fake) ClosePageant() error                           { f.note("close pageant"); return nil }
func (f *fake) Checksum() (version.ChecksumResult, error)     { return f.checksum, f.checksumErr }
func (f *fake) Device(kind string) error {
	if f.noDevice == kind {
		return hw.ErrUnavailable
	}
	return nil
}
func (f *fake) PageantOwner() (transport.Peer, bool) {
	if f.pageant == nil {
		return transport.Peer{}, false
	}
	return *f.pageant, true
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func agentKey(k ssh.PublicKey) *sshagent.Key {
	return &sshagent.Key{Format: k.Type(), Blob: k.Marshal(), Comment: "key"}
}

func authorized(k ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(k)) }

// up is an agent with n keys, which the checks have nothing to say about.
func up(t *testing.T, n int) AgentInfo {
	a := AgentInfo{Backend: agent.Backend{Mode: "keys", SpeaksOps: true}, Version: version.Version}
	for range n {
		a.Keys = append(a.Keys, agentKey(newKey(t)))
	}
	return a
}

// healthy is a PC with nothing wrong on it.
func healthy(t *testing.T) (*fake, Options) {
	f := &fake{agent: up(t, 1), daemonPID: 7, pageant: &transport.Peer{PID: 7, Exe: `C:\sshush\sshushd.exe`},
		programs: map[string]string{"git": gitExe, "ssh": winSSH},
		files:    map[string]string{winSSH: ""},
		checksum: version.ChecksumResult{Verified: true, Message: "verified"}}
	return f, Options{System: f, SocketPath: pipe, ProcessEnv: true,
		Config: config.Config{AgentType: config.AgentTypeKeys, SocketPath: pipe, PageantEmulation: true, CygwinSocket: cygSock}}
}

func TestChecks(t *testing.T) {
	key := newKey(t)
	foreign := AgentInfo{Err: transport.ErrForeignPipe}
	down := AgentInfo{Err: errors.New("dial: nothing there")}
	lockedVault := AgentInfo{Backend: agent.Backend{Mode: "vault", SpeaksOps: true, VaultLocked: true}, Version: version.Version}
	stranger := AgentInfo{Backend: agent.Backend{Mode: "keys"}, VersionErr: agent.ErrOpUnsupported, Server: transport.Peer{Exe: `C:\1Password.exe`}}
	withKey := func(a AgentInfo) AgentInfo {
		a.Keys = append(slices.Clone(a.Keys), agentKey(key))
		return a
	}
	restart := "sshush stop, sshush start"

	for _, tc := range []struct {
		name, id string
		set      func(f *fake, o *Options)
		want     Status
		says     string // in the detail
		fix      string // what applying the fix does; "" for no fix
	}{
		{"up", "agent.running", nil, OK, "keys agent", ""},
		{"down", "agent.running", func(f *fake, o *Options) { f.agent = down }, Fail, "nothing answers", "sshush start"},
		{"down, external", "agent.running", func(f *fake, o *Options) { f.agent = down; o.Config.AgentType = config.AgentTypeExternal }, Fail, "", ""},
		{"another program", "agent.running", func(f *fake, o *Options) { f.agent = stranger }, Fail, "1Password", ""},
		{"external", "agent.running", func(f *fake, o *Options) { f.agent = stranger; o.Config.AgentType = config.AgentTypeExternal }, OK, "", ""},
		{"foreign pipe", "agent.running", func(f *fake, o *Options) { f.agent = foreign }, Fail, "another account", ""},
		{"locked", "agent.running", func(f *fake, o *Options) { f.agent = lockedVault }, Warn, "locked", ""},

		{"same", "agent.version", nil, OK, "", ""},
		{"other", "agent.version", func(f *fake, o *Options) { f.agent.Version = "0.0.1" }, Warn, "0.0.1", restart},
		{"too old to say", "agent.version", func(f *fake, o *Options) { f.agent.VersionErr = agent.ErrOpUnknown }, Warn, "older", restart},
		{"other, on Windows from WSL", "agent.version", func(f *fake, o *Options) {
			f.agent.Version = "0.0.1"
			o.Config.AgentType = config.AgentTypeWindows
		}, Warn, "", ""},
		{"down", "agent.version", func(f *fake, o *Options) { f.agent = down }, Skip, "", ""},

		{"some", "agent.keys", nil, OK, "1 key", ""},
		{"none", "agent.keys", func(f *fake, o *Options) { f.agent = up(t, 0) }, Warn, "", ""},
		{"locked", "agent.keys", func(f *fake, o *Options) { f.agent = lockedVault }, Skip, "", ""},
		{"list fails", "agent.keys", func(f *fake, o *Options) { f.agent.KeysErr = errors.New("no") }, Fail, "", ""},
		{"signs", "agent.sign", nil, OK, "", ""},
		{"does not", "agent.sign", func(f *fake, o *Options) { f.signErr = errors.New("refused") }, Fail, "refused", ""},
		{"logs in", "agent.login", nil, OK, "logged in to 127.0.0.1:2222 with me,", ""},
		{"cannot log in", "agent.login", func(f *fake, o *Options) {
			f.login = selftest.Check{Name: "ssh", Detail: "✗ login to 127.0.0.1:2222: refused", Status: selftest.Fail}
		}, Fail, "machine: login to 127.0.0.1:2222: refused", ""},
		{"constrained", "agent.login", func(f *fake, o *Options) {
			f.login = selftest.Check{Name: "ssh", Detail: "every key is constrained", Status: selftest.Warn}
		}, Warn, "constrained", ""},
		{"no keys to log in with", "agent.login", func(f *fake, o *Options) { f.agent = up(t, 0) }, Skip, "", ""},
		{"down, no login", "agent.login", func(f *fake, o *Options) { f.agent = down }, Skip, "", ""},

		{"absent", "win.sshagent-service", nil, OK, "", ""},
		{"holds the pipe", "win.sshagent-service", func(f *fake, o *Options) { f.service = platform.ServiceState{Exists: true, Running: true} }, Fail, "holds the pipe",
			"elevated doctor --fix=win.sshagent-service --elevated --no-color"},
		{"already admin", "win.sshagent-service", func(f *fake, o *Options) {
			f.service, f.elevated = platform.ServiceState{Exists: true, Running: true}, true
		}, Fail, "", "disable ssh-agent"},
		{"on its own pipe", "win.sshagent-service", func(f *fake, o *Options) {
			f.service = platform.ServiceState{Exists: true, Running: true}
			o.SocketPath = platform.SSHushPipeName
		}, Warn, "", "elevated doctor --fix=win.sshagent-service --elevated --no-color"},
		{"automatic", "win.sshagent-service", func(f *fake, o *Options) { f.service = platform.ServiceState{Exists: true, Automatic: true} }, Warn, "at boot",
			"elevated doctor --fix=win.sshagent-service --elevated --no-color"},
		{"disabled", "win.sshagent-service", func(f *fake, o *Options) { f.service = platform.ServiceState{Exists: true} }, OK, "", ""},
		{"chosen", "win.sshagent-service", func(f *fake, o *Options) {
			f.service = platform.ServiceState{Exists: true, Running: true}
			o.Config.AgentType = config.AgentTypeExternal
		}, OK, "", ""},

		{"none", "win.sshagent-keys", nil, OK, "", ""},
		{"denied", "win.sshagent-keys", func(f *fake, o *Options) { f.storedErr = wincng.ErrAccessDenied }, Warn, "", "console import windows-agent"},
		{"missing", "win.sshagent-keys", func(f *fake, o *Options) { f.stored = []ssh.PublicKey{key, nil} }, Warn, "2 keys", "console import windows-agent"},
		{"imported", "win.sshagent-keys", func(f *fake, o *Options) { f.stored = []ssh.PublicKey{key}; f.agent = withKey(f.agent) }, OK, "", ""},
		{"locked", "win.sshagent-keys", func(f *fake, o *Options) { f.stored = []ssh.PublicKey{key}; f.agent = lockedVault }, Skip, "", ""},

		{"ours", "win.pageant-owner", nil, OK, "", ""},
		{"another", "win.pageant-owner", func(f *fake, o *Options) { f.pageant = &transport.Peer{PID: 9, Exe: "pageant.exe"} }, Warn, "pageant.exe", "close pageant, " + restart},
		{"nobody", "win.pageant-owner", func(f *fake, o *Options) { f.pageant = nil }, Warn, "", ""},
		{"not wanted", "win.pageant-owner", func(f *fake, o *Options) { o.Config.PageantEmulation = false }, Skip, "", ""},

		{"ours", "win.pipe-owner", nil, OK, "", ""},
		{"foreign", "win.pipe-owner", func(f *fake, o *Options) { f.agent = foreign; f.env = map[string]string{"USERNAME": "Me Too"} }, Fail, "another account", `pipe \\.\pipe\sshush-agent-me-too`},
		{"another program", "win.pipe-owner", func(f *fake, o *Options) { f.agent = stranger }, Fail, "1Password", `pipe \\.\pipe\sshush-agent`},
		{"not a pipe", "win.pipe-owner", func(f *fake, o *Options) { o.SocketPath = "/tmp/s" }, Skip, "", ""},

		{"unset", "env.ssh_auth_sock", nil, OK, "not needed", ""},
		{"ours, with slashes", "env.ssh_auth_sock", func(f *fake, o *Options) { f.user = map[string]string{authSockVar: "//./pipe/OpenSSH-ssh-agent"} }, OK, "", ""},
		{"dead", "env.ssh_auth_sock", func(f *fake, o *Options) { f.user = map[string]string{authSockVar: `\\.\pipe\old`} }, Fail, "nothing answers", "clearenv SSH_AUTH_SOCK"},
		{"another agent", "env.ssh_auth_sock", func(f *fake, o *Options) {
			f.user = map[string]string{authSockVar: `\\.\pipe\foreign`}
			f.answers = map[string]bool{`\\.\pipe\foreign`: true}
		}, Warn, "another agent", "clearenv SSH_AUTH_SOCK"},
		// Clearing the user's would leave the machine's, which takes an administrator.
		{"dead, machine-wide", "env.ssh_auth_sock", func(f *fake, o *Options) { f.machine = map[string]string{authSockVar: `\\.\pipe\old`} }, Fail, "whole machine", "setenv SSH_AUTH_SOCK " + pipe},
		{"unset, own pipe", "env.ssh_auth_sock", func(f *fake, o *Options) { o.SocketPath = platform.SSHushPipeName }, Warn, "", "setenv SSH_AUTH_SOCK " + platform.SSHushPipeName},
		{"unset, own pipe in IdentityAgent", "env.ssh_auth_sock", func(f *fake, o *Options) {
			o.SocketPath = platform.SSHushPipeName
			f.files["/home/me/.ssh/config"] = "Host *\n  IdentityAgent //./pipe/sshush-agent\n"
		}, OK, "", ""},
		{"this window's", "env.ssh_auth_sock", func(f *fake, o *Options) { f.env = map[string]string{authSockVar: "elsewhere"} }, Warn, "this window only", ""},
		{"the tray's does not matter", "env.ssh_auth_sock", func(f *fake, o *Options) {
			f.env = map[string]string{authSockVar: "elsewhere"}
			o.ProcessEnv = false
		}, OK, "", ""},
		{"Git Bash", "env.ssh_auth_sock", func(f *fake, o *Options) {
			f.env = map[string]string{authSockVar: "/c/Users/me/.config/sshush/cygwin-agent.sock"}
		}, OK, "", ""},
		{"Unix, dead", "env.ssh_auth_sock", func(f *fake, o *Options) {
			f.os, o.SocketPath, f.env = "linux", "/run/sshush.sock", map[string]string{authSockVar: "/tmp/gone"}
		}, Fail, "", ""},
		{"Unix, ours", "env.ssh_auth_sock", func(f *fake, o *Options) {
			f.os, o.SocketPath, f.env = "linux", "/run/sshush.sock", map[string]string{authSockVar: "/run/sshush.sock"}
		}, OK, "", ""},

		{"Windows' ssh", "git.ssh", nil, OK, winSSH, ""},
		{"no git", "git.ssh", func(f *fake, o *Options) { f.programs = nil }, Skip, "", ""},
		{"Git's own", "git.ssh", func(f *fake, o *Options) { f.files[gitsSSH] = "" }, Warn, gitsSSH, "git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe"},
		{"Git's own, no Cygwin socket", "git.ssh", func(f *fake, o *Options) { f.files[gitsSSH] = ""; o.Config.CygwinSocket = "" }, Fail, "", "git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe"},
		{"Git's own, through the Cygwin socket", "git.ssh", func(f *fake, o *Options) {
			f.files[gitsSSH] = ""
			f.env = map[string]string{authSockVar: "/c/Users/me/.config/sshush/cygwin-agent.sock"}
		}, OK, "", ""},
		{"core.sshCommand keeps its arguments", "git.ssh", func(f *fake, o *Options) {
			f.files[gitsSSH] = ""
			f.git = map[string]string{"core.sshCommand": "global\tssh -i ~/.ssh/work"}
		}, Warn, "core.sshCommand", "git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe -i ~/.ssh/work"},
		{"core.sshCommand of a repository", "git.ssh", func(f *fake, o *Options) {
			f.git = map[string]string{"core.sshCommand": "local\t/usr/bin/ssh"}
		}, Warn, "local", ""},
		{"core.sshCommand is Windows' ssh", "git.ssh", func(f *fake, o *Options) {
			f.files[gitsSSH] = ""
			f.git = map[string]string{"core.sshCommand": "global\tC:/Windows/System32/OpenSSH/ssh.exe"}
		}, OK, "", ""},
		{"GIT_SSH_COMMAND wins", "git.ssh", func(f *fake, o *Options) {
			f.env = map[string]string{"GIT_SSH_COMMAND": `"C:/msys64/usr/bin/ssh.exe" -v`}
			f.git = map[string]string{"core.sshCommand": "global\tC:/Windows/System32/OpenSSH/ssh.exe"}
		}, Warn, "GIT_SSH_COMMAND", ""},
		{"GIT_SSH with a space", "git.ssh", func(f *fake, o *Options) { f.env = map[string]string{"GIT_SSH": `C:\Program Files\PuTTY\plink.exe`} }, OK, "Pageant", ""},

		{"not used", "git.signing", nil, Skip, "", ""},
		{"loaded", "git.signing", func(f *fake, o *Options) {
			f.agent = withKey(f.agent)
			f.git = map[string]string{"gpg.format": "global\tssh", "user.signingkey": "global\tkey::" + strings.TrimSpace(authorized(key))}
		}, OK, "", ""},
		{"not loaded, from a file", "git.signing", func(f *fake, o *Options) {
			f.files["/home/me/.ssh/id.pub"] = authorized(key)
			f.git = map[string]string{"gpg.format": "global\tssh", "user.signingkey": "global\t~/.ssh/id.pub"}
		}, Warn, ssh.FingerprintSHA256(key), ""},
		{"a program that cannot reach the pipe", "git.signing", func(f *fake, o *Options) {
			f.agent = withKey(f.agent)
			f.git = map[string]string{"gpg.format": "global\tssh", "user.signingkey": "global\tkey::" + strings.TrimSpace(authorized(key)),
				"gpg.ssh.program": "global\tC:/Program Files/Git/usr/bin/ssh-keygen.exe"}
		}, Warn, "cannot open sshush's pipe", "git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe"},
		{"sshush-sign", "git.signing", func(f *fake, o *Options) {
			f.agent = withKey(f.agent)
			f.git = map[string]string{"gpg.format": "global\tssh", "user.signingkey": "global\tkey::" + strings.TrimSpace(authorized(key)),
				"gpg.ssh.program": "global\tC:/sshush/sshush-sign.exe", "gpg.ssh.allowedSignersFile": "global\tx"}
		}, OK, "", ""},
		{"unset", "git.signing", func(f *fake, o *Options) { f.git = map[string]string{"gpg.format": "global\tssh"} }, Warn, "", ""},

		{"none", "ssh.config", nil, OK, "", ""},
		{"another agent", "ssh.config", func(f *fake, o *Options) {
			f.files["/home/me/.ssh/config"] = "# IdentityAgent none\r\nHost *\r\n  IdentityAgent = \"//./pipe/other\"\r\n"
		}, Warn, "line 3", ""},
		{"no agent", "ssh.config", func(f *fake, o *Options) { f.files["/home/me/.ssh/config"] = "IdentityAgent none\n" }, Warn, "no agent", ""},
		{"ours", "ssh.config", func(f *fake, o *Options) {
			f.files["/home/me/.ssh/config"] = "IdentityAgent //./pipe/openssh-ssh-agent\n"
		}, OK, "", ""},
		{"IdentitiesOnly, loaded", "ssh.config", func(f *fake, o *Options) {
			f.agent = withKey(f.agent)
			f.files["/home/me/.ssh/w.pub"] = authorized(key)
			f.files["/home/me/.ssh/config"] = "Host a\nIdentityFile ~/.ssh/w\nIdentitiesOnly yes\n"
		}, OK, "", ""},
		{"IdentitiesOnly, not loaded", "ssh.config", func(f *fake, o *Options) {
			f.files["/home/me/.ssh/w.pub"] = authorized(key)
			f.files["/home/me/.ssh/config"] = "Host a\nIdentityFile ~/.ssh/w\nIdentitiesOnly yes\n"
		}, Warn, "does not have that key", ""},

		{"few", "ssh.too-many-keys", func(f *fake, o *Options) { f.agent = up(t, 5) }, OK, "", ""},
		{"many", "ssh.too-many-keys", func(f *fake, o *Options) { f.agent = up(t, 6) }, Warn, "6 keys", ""},

		{"none", "keys.pending", nil, OK, "", ""},
		{"cannot ask", "keys.pending", func(f *fake, o *Options) {
			f.agent.Pending = []agent.PendingKey{{Path: "/k", Reason: agent.PendingEncrypted}}
		}, Warn, "unlock-key", ""},
		{"asks", "keys.pending", func(f *fake, o *Options) {
			f.agent.Pending = []agent.PendingKey{{Path: "/k", Reason: agent.PendingEncrypted}, {Path: "/j", Reason: agent.PendingUnreadable, Detail: "gone"}}
			o.UnlockPending = func(_ context.Context, p []agent.PendingKey) error { f.note("unlock", p[0].Path); return nil }
		}, Warn, "gone", "unlock /k"},

		{"no WSL", "wsl.distros", nil, Skip, "", ""},
		{"shares", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running = "wsl.exe", "Ubuntu\r\ndocker-desktop\r\n"
			f.probe = "version sshush " + version.Version + " (go linux/amd64)\nanswers 0\nconfig\n[agent]\ntype = \"windows\"\n"
		}, OK, "Ubuntu: uses this agent", ""},
		{"not installed", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running, f.probe = "wsl.exe", "Ubuntu\n", "version \nconfig\n"
		}, OK, "is not set up", ""},
		{"set up with the relay", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running = "wsl.exe", "Ubuntu\n"
			f.probe = "version \nrelay sshush-wsl-relay " + version.Version + "\nanswers 0\nstatus {\"transport\":\"vsock\"}\nconfig\n"
		}, OK, "uses this agent by vsock", ""},
		{"old relay", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running = "wsl.exe", "Ubuntu\n"
			f.probe = "version \nrelay sshush-wsl-relay 0.0.1\nanswers 0\nstatus {\"transport\":\"mux\"}\nconfig\n"
		}, Warn, "sshush wsl setup Ubuntu", ""},
		{"relay is down", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running = "wsl.exe", "Ubuntu\n"
			f.probe = "version sshush " + version.Version + "\nanswers 2\nconfig\n[agent]\ntype = \"windows\"\n"
		}, Warn, "sshush start", ""},
		{"other version", "wsl.distros", func(f *fake, o *Options) {
			f.programs["wsl.exe"], f.running = "wsl.exe", "Ubuntu\n"
			f.probe = "version sshush 0.0.1\nanswers 0\nconfig\n[agent]\ntype = \"windows\"\n"
		}, Warn, "0.0.1", ""},

		{"not in WSL", "wsl.relay", nil, Skip, "", ""},
		{"by vsock", "wsl.relay", relays("vsock", version.Version), OK, "by vsock", ""},
		{"another version on Windows", "wsl.relay", relays("mux", "9.9.9"), Warn, "9.9.9", ""},
		{"slow", "wsl.relay", relays("exec", ""), Warn, "for each connection", ""},
		{"nothing works", "wsl.relay", relays("none", ""), Warn, "windows_transport", ""},

		{"absent", "ide.vscode", nil, Skip, "", ""},
		{"Git's ssh", "ide.vscode", func(f *fake, o *Options) {
			f.env = map[string]string{"APPDATA": `C:\Users\me\AppData\Roaming`}
			f.files[filepath.ToSlash(settings)] = "{\n// why\n\"remote.SSH.path\": \"C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\ssh.exe\",\n}"
		}, Warn, gitsSSH, ""},
		{"commented out", "ide.vscode", func(f *fake, o *Options) {
			f.env = map[string]string{"APPDATA": `C:\Users\me\AppData\Roaming`}
			f.files[filepath.ToSlash(settings)] = "{\n//\"remote.SSH.path\": \"C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\ssh.exe\",\n\"git.path\": \"C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\git.exe\"}"
		}, OK, "", ""},

		{"good", "binaries.checksum", nil, OK, "", ""},
		{"bad", "binaries.checksum", func(f *fake, o *Options) { f.checksumErr = version.ErrChecksumMismatch }, Fail, "Reinstall", ""},
		{"offline", "binaries.checksum", func(f *fake, o *Options) { f.checksumErr = errors.New("no network") }, Skip, "", ""},
	} {
		t.Run(tc.id+"/"+tc.name, func(t *testing.T) {
			f, o := healthy(t)
			if tc.set != nil {
				tc.set(f, &o)
			}
			// The fake's files are looked up with forward slashes when read, as
			// the joined ones are, and as written when only their being there counts.
			got, err := RunOne(t.Context(), o, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want || !strings.Contains(got.Detail, tc.says) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Detail, tc.want, tc.says)
			}
			if len(f.did) > 0 {
				t.Errorf("looking changed something: %v", f.did)
			}
			if (got.Fix != nil) != (tc.fix != "") {
				t.Fatalf("fix: got %+v, want %q", got.Fix, tc.fix)
			}
			if got.Fix == nil {
				return
			}
			if err := Apply(t.Context(), f, got); err != nil && !errors.Is(err, ErrInWindow) {
				t.Fatal(err)
			}
			if did := strings.Join(f.did, ", "); did != tc.fix {
				t.Errorf("the fix did %q, want %q", did, tc.fix)
			}
		})
	}
}

// Nothing fails or warns on a PC with nothing wrong, off Windows either.
func TestHealthy(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		f, o := healthy(t)
		f.os = goos
		if goos == "linux" {
			o.SocketPath = "/run/sshush.sock"
			f.env = map[string]string{authSockVar: o.SocketPath}
		}
		for _, r := range Run(t.Context(), o) {
			if r.Status == Fail || r.Status == Warn {
				t.Errorf("%s: %s: %s", goos, r.ID, r.Detail)
			}
		}
	}
}

func TestRunOrderAndTimeout(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	result := func(r Result) func(context.Context) Result { return func(context.Context) Result { return r } }
	report := run(t.Context(), []Check{
		{ID: "ok", Run: result(ok(""))},
		{ID: "skip", Run: result(skip(""))},
		{ID: "hangs", Run: func(context.Context) Result { <-block; return ok("") }},
		{ID: "fail", Run: result(fail(""))},
		{ID: "ok2", Run: result(ok(""))},
		{ID: "panics", Run: func(context.Context) Result { panic("oops") }},
	}, 50*time.Millisecond)
	var ids []string
	for _, f := range report {
		ids = append(ids, f.ID)
	}
	if got := strings.Join(ids, " "); got != "fail hangs ok ok2 skip panics" {
		t.Errorf("order: %s", got)
	}
	if f, _ := report.Find("hangs"); f.Status != Warn || !strings.Contains(f.Detail, "no answer") {
		t.Errorf("a check that hangs: %+v", f)
	}
}

// What nobody asked for uses no key and no network.
func TestBackground(t *testing.T) {
	_, o := healthy(t)
	o.Background = true
	for _, c := range Checks(o) {
		if c.ID == "agent.sign" || c.ID == "agent.login" || c.ID == "binaries.checksum" || c.ID == "wsl.distros" {
			t.Errorf("%s runs in the background", c.ID)
		}
	}
}

func TestApplyWithoutAFix(t *testing.T) {
	if err := Apply(t.Context(), &fake{}, Finding{ID: "x"}); err == nil {
		t.Error("applied nothing, without an error")
	}
}

func TestJSONSnapshot(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "1.2.3"
	f, o := healthy(t)
	f.agent = AgentInfo{Err: errors.New("dial")}
	f.service = platform.ServiceState{Exists: true, Running: true}
	got, err := json.MarshalIndent(Run(t.Context(), o).JSON(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.json")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")) {
		t.Errorf("JSON changed (UPDATE_GOLDEN=1 to accept):\n%s", got)
	}
}

func TestParseProbeConfigThatIsNotTOML(t *testing.T) {
	d := parseProbe("Ubuntu", "version sshush 1\nconfig\n[[[\n")
	if d.CanSetUp() || d.Ready() {
		t.Errorf("a config that cannot be read would be set up over: %+v", d)
	}
	if d := parseProbe("Ubuntu", "version sshush 1\nconfig\n"); !d.CanSetUp() {
		t.Errorf("a distro with no config cannot be set up: %+v", d)
	}
}

// relays sets the machine up as a distro whose relay reaches Windows by
// transport, where the sshush is version windows.
func relays(transport, windows string) func(*fake, *Options) {
	return func(f *fake, o *Options) {
		f.os = "linux"
		o.Config.AgentType = config.AgentTypeWindows
		o.SocketPath = "/home/me/s.sock"
		f.files["/home/me/s.sock.relay.json"] = `{"version":"` + version.Version + `","transport":"` + transport + `","windows":"` + windows + `"}`
	}
}

func TestDistroCanSetUp(t *testing.T) {
	for probe, want := range map[string]bool{
		"version \nconfig\n": true,
		"version \nrelay sshush-wsl-relay " + version.Version + "\nanswers 0\nconfig\n": false,
		"version \nrelay sshush-wsl-relay 0.0.1\nanswers 0\nconfig\n":                   true,
		"version \nconfig\n[agent]\ntype = \"keys\"\n":                                  false,
		"version sshush 1\nanswers 0\nconfig\n[agent]\ntype = \"windows\"\n":            false,
		"version sshush 1\nanswers 0\nconfig\n[agent]\ntype = \"vault\"\n":              false,
	} {
		if d := parseProbe("Ubuntu", probe); d.CanSetUp() != want {
			t.Errorf("%q: CanSetUp = %v (%s)", probe, d.CanSetUp(), d.State())
		}
	}
}

func TestDevices(t *testing.T) {
	for _, tc := range []struct {
		id, missing string
		hardware    []config.Hardware
		want        Status
	}{
		{"hw.tpm", "", nil, OK},
		{"hw.tpm", hw.KindTPM, nil, Skip},
		{"hw.cards", hw.KindCard, nil, Skip},
		{"hw.cards", hw.KindCard, []config.Hardware{{Auto: true}}, Warn},
	} {
		f, o := healthy(t)
		f.noDevice, o.Config.Hardware = tc.missing, tc.hardware
		if got, err := RunOne(context.Background(), o, tc.id); err != nil || got.Status != tc.want {
			t.Errorf("%+v: %+v %v", tc, got, err)
		}
	}
}

func TestParseProbeHomeAndSocket(t *testing.T) {
	d := parseProbe("Ubuntu", "home /home/a b\nsshconfig /home/a b/dots/ssh_config\nversion \nrelay sshush-wsl-relay 1\nsocket /home/a b/.ssh/s.sock\nanswers 0\nconfig\n")
	if d.Home != "/home/a b" || d.Socket != "/home/a b/.ssh/s.sock" || !d.Answers || d.SSHConfig != "/home/a b/dots/ssh_config" {
		t.Errorf("got %+v", d)
	}
}
