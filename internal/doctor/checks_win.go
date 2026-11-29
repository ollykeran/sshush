package doctor

import (
	"context"
	"errors"
	"strings"

	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
)

const (
	sshAgentService = platform.OpenSSHAgentService
	authSockVar     = "SSH_AUTH_SOCK"
)

func (e *env) service(context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	s, err := e.sys.Service(sshAgentService)
	if err != nil {
		return skip("could not be asked about: %v", err)
	}
	if !s.Exists || (!s.Running && !s.Automatic) {
		return ok("not running, and not started by Windows")
	}
	if e.Config.IsExternal() && platform.IsOpenSSHAgentPipe(e.SocketPath) {
		return ok("in use: the config names its pipe ([agent].type = \"external\")")
	}
	var r Result
	takesPipe := platform.IsOpenSSHAgentPipe(e.SocketPath)
	switch {
	case s.Running && takesPipe:
		r = fail("it is running, and holds the pipe sshush is set to use, %s", e.SocketPath)
	case s.Running:
		r = warn("it is running; ssh uses it wherever SSH_AUTH_SOCK and IdentityAgent do not name sshush's pipe")
	case takesPipe:
		r = warn("Windows starts it at boot, and it then holds the pipe sshush is set to use, %s", e.SocketPath)
	default:
		r = warn("Windows starts it at boot")
	}
	r = r.fixedBy("Stop and disable the ssh-agent service", func(context.Context) error {
		return e.sys.DisableService(sshAgentService)
	})
	r.Fix.NeedsAdmin = true
	return r
}

func (e *env) serviceKeys(context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	withFix := func(r Result) Result {
		r.Fix = &Fix{Describe: "Import them into sshush, in a PowerShell window", NeedsAdmin: true, Console: []string{"import", "windows-agent"}}
		return r
	}
	stored, err := e.sys.StoredKeys()
	if errors.Is(err, wincng.ErrAccessDenied) {
		return withFix(warn("the ssh-agent service has a key store, which only an administrator may look into; it may hold keys sshush does not"))
	}
	if err != nil {
		return skip("could not be read: %v", err)
	}
	if len(stored) == 0 {
		return ok("none")
	}
	a := e.agent()
	if r, unknown := keysUnknown(a); unknown {
		r.Detail = plural(len(stored), "key") + " in its store; " + r.Detail + ", so whether sshush has them is not known"
		return r
	}
	missing := 0
	for _, k := range stored {
		if k == nil || !loaded(a, k) {
			missing++
		}
	}
	if missing == 0 {
		return ok("sshush has every one of them")
	}
	return withFix(warn("%s in the ssh-agent service's store that sshush does not have", plural(missing, "key")))
}

func (e *env) pageantOwner(context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	if !e.Config.OwnsAgentKeys() || !e.Config.PageantEmulation {
		return skip("sshush is not set to answer as Pageant")
	}
	owner, taken := e.sys.PageantOwner()
	pid, running := e.sys.DaemonPID()
	// The pidfile outlives a daemon that was killed, so its number alone, which
	// Windows may have given to another program, does not say who this is.
	ours := running && uint32(pid) == owner.PID
	switch {
	case taken && ours:
		return ok("sshush answers as Pageant")
	case taken:
		name := owner.Exe
		if name == "" {
			name = "another program"
		}
		return warn("%s answers as Pageant, so PuTTY, WinSCP and MobaXterm use its keys", name).
			fixedBy("Close that program's Pageant, and restart the agent to take its place; a vault locks, and keys added by hand are dropped", func(ctx context.Context) error {
				if err := e.sys.ClosePageant(); err != nil {
					return err
				}
				if e.agent().Err != nil {
					return e.start(ctx)
				}
				if err := e.sys.SSHush(ctx, "stop"); err != nil {
					return err
				}
				return e.start(ctx)
			})
	case e.agent().Err != nil:
		return skip("the agent is not running")
	}
	return warn("nothing answers as Pageant; restart the agent so that it does")
}

func (e *env) pipeOwner(context.Context) Result {
	if !e.windows() || !strings.HasPrefix(normalPipe(e.SocketPath), `\\.\pipe\`) {
		return skip("the agent does not use a Windows pipe")
	}
	if e.Config.IsExternal() {
		return skip("the agent is not sshush's")
	}
	a := e.agent()
	ownPipe := func(r Result) Result {
		pipe := e.perUserPipe()
		if normalPipe(pipe) == normalPipe(e.SocketPath) {
			return r
		}
		return r.fixedBy("Give sshush a pipe of its own, "+pipe+", in the config and SSH_AUTH_SOCK; then start the agent", func(ctx context.Context) error {
			return e.sys.UsePipe(pipe)
		})
	}
	switch {
	case errors.Is(a.Err, transport.ErrForeignPipe):
		return ownPipe(fail("%v", a.Err))
	case a.Err != nil:
		return skip("the agent is not running")
	case !a.Backend.SpeaksOps:
		return ownPipe(fail("%s serves it, so sshush cannot", e.serverName(a)))
	}
	return ok("sshush serves %s", e.SocketPath)
}

// perUserPipe is a pipe name no other user's sshush takes.
func (e *env) perUserPipe() string {
	user := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`\/:*?"<>|' `, r) {
			return '-'
		}
		return r
	}, strings.ToLower(e.sys.Getenv("USERNAME")))
	if user == "" {
		return platform.SSHushPipeName
	}
	return platform.SSHushPipeName + "-" + user
}

// normalPipe is a pipe's name in the one form it is compared in: Windows
// ignores case and takes either slash.
func normalPipe(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
}

// isOurs reports whether p names the agent: its socket or pipe, or the socket
// file it serves Cygwin programs on.
func (e *env) isOurs(p string) bool {
	p = strings.TrimSpace(p)
	if rest, found := strings.CutPrefix(p, "~"); found {
		p = e.sys.Home() + rest
	}
	if !e.windows() {
		return p != "" && p == e.SocketPath
	}
	return p != "" && (normalPipe(p) == normalPipe(e.SocketPath) || e.isCygwinSocket(p))
}

func (e *env) isCygwinSocket(p string) bool {
	return e.Config.CygwinSocket != "" && e.Config.OwnsAgentKeys() &&
		normalPipe(msysToWindows(p)) == normalPipe(utils.ExpandHomeDirectory(e.Config.CygwinSocket))
}

// msysToWindows is p, if it is written the way Git Bash and Cygwin write a
// path (/c/Users, /cygdrive/c/Users), as Windows writes it.
func msysToWindows(p string) string {
	rest := strings.TrimPrefix(p, "/cygdrive")
	if len(rest) >= 3 && rest[0] == '/' && rest[2] == '/' {
		return rest[1:2] + ":" + rest[2:]
	}
	return p
}

func (e *env) authSock(context.Context) Result {
	process := ""
	if e.ProcessEnv {
		process = strings.TrimSpace(e.sys.Getenv(authSockVar))
	}
	if !e.windows() {
		switch {
		case !e.ProcessEnv:
			return skip("this program does not have your shell's environment")
		case e.isOurs(process):
			return ok("names the agent")
		case process == "":
			return warn("not set in this shell; 'eval $(sshush start)' sets it")
		case e.sys.Answers(process):
			return warn("names another agent, %s; 'eval $(sshush start)' sets it", process)
		}
		return fail("names %s, where nothing answers; 'eval $(sshush start)' sets it", process)
	}

	user, _ := e.sys.UserEnv(authSockVar)
	machine, _ := e.sys.MachineEnv(authSockVar)
	user, machine = strings.TrimSpace(user), strings.TrimSpace(machine)
	value, scope := user, "for your account"
	if value == "" {
		value, scope = machine, "for the whole machine"
	}
	// Unset, ssh uses Windows' own agent's pipe.
	unsetWorks := platform.IsOpenSSHAgentPipe(e.SocketPath)
	withFix := func(r Result) Result {
		if unsetWorks && machine == "" {
			return r.fixedBy("Clear SSH_AUTH_SOCK for your account: ssh finds sshush's pipe without it", func(context.Context) error {
				return e.sys.ClearUserEnv(authSockVar)
			})
		}
		return r.fixedBy("Set SSH_AUTH_SOCK for your account to "+e.SocketPath, func(context.Context) error {
			return e.sys.SetUserEnv(authSockVar, e.SocketPath)
		})
	}
	switch {
	case value == "" && !unsetWorks && !e.configNamesAgent():
		if !e.isOurs(process) {
			return withFix(warn("not set, so ssh does not look for sshush at %s", e.SocketPath))
		}
		return ok("set in this window")
	case value != "" && !e.isOurs(value) && e.sys.Answers(value):
		return withFix(warn("set %s to another agent, %s", scope, value))
	case value != "" && !e.isOurs(value):
		return withFix(fail("set %s to %s, where nothing answers", scope, value))
	case process != "" && !e.isOurs(process):
		return warn("set to %s in this window only; a new window has it right", process)
	case value == "" && process == "":
		return ok("not set, and not needed")
	}
	return ok("names the agent")
}
