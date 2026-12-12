package doctor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/version"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// maxAuthTries is how many keys a server takes by default before it hangs up,
// less the one try it counts against whoever asks with none.
const maxAuthTries = 5

func (e *env) agentRunning(context.Context) Result {
	a := e.agent()
	if errors.Is(a.Err, transport.ErrForeignPipe) {
		return fail("the pipe %s is another account's, so the agent cannot run on it", e.SocketPath)
	}
	if a.Err != nil {
		switch {
		case e.Config.IsExternal():
			return fail("no agent answers at %s; start the program that serves it", e.SocketPath)
		case e.Config.RelaysToWindows() && e.sys.Answers(e.SocketPath):
			return fail("the relay is running, but the sshush agent on Windows does not answer").fixedBy("Start the agent on Windows", e.start)
		}
		return fail("nothing answers at %s", e.SocketPath).fixedBy("Start the agent", e.start)
	}
	if !a.Backend.SpeaksOps && !e.Config.IsExternal() {
		return fail("%s answers at %s, not sshush", e.serverName(a), e.SocketPath)
	}
	if a.Backend.Mode == "vault" && a.Backend.VaultLocked {
		return warn("running, with its vault locked; unlock it with 'sshush unlock'")
	}
	return ok("%s agent at %s", a.Backend.Mode, e.SocketPath)
}

func (e *env) start(ctx context.Context) error { return e.sys.SSHush(ctx, "start") }

// serverName is the program that serves the agent's pipe, to show.
func (e *env) serverName(a AgentInfo) string {
	if a.Server.Exe != "" {
		return a.Server.Exe
	}
	if e.windows() {
		if s, err := e.sys.Service(sshAgentService); err == nil && s.Running {
			return "Windows' ssh-agent service"
		}
	}
	return "another program"
}

// agentMemory says how the agent keeps secrets in memory, and what would
// keep them safer.
func (e *env) agentMemory(context.Context) Result {
	a := e.agent()
	switch {
	case a.Err != nil:
		return skip("the agent is not running")
	case !a.Backend.SpeaksOps:
		return skip("the agent is not sshush's")
	case a.Memory == nil:
		return skip("the agent did not say: it is older than this sshush")
	}
	if w := a.Memory.Weakness(); w != "" {
		return warn("%s: %s", audit.Clean(a.Memory.String()), audit.Clean(w))
	}
	return ok("%s", audit.Clean(a.Memory.String()))
}

func (e *env) agentVersion(context.Context) Result {
	a := e.agent()
	if a.Err != nil {
		return skip("the agent is not running")
	}
	if !a.Backend.SpeaksOps {
		return skip("the agent is not sshush's")
	}
	var r Result
	switch {
	case a.VersionErr == nil && a.Version == version.Version:
		return ok("%s", a.Version)
	case a.VersionErr == nil:
		r = warn("the agent is sshush %s and this is %s", a.Version, version.Version)
	case errors.Is(a.VersionErr, agent.ErrOpUnknown):
		r = warn("the agent is an older sshush than this one, %s", version.Version)
	default:
		return skip("the agent did not say: %v", a.VersionErr)
	}
	switch {
	case e.Config.IsExternal():
		return r
	case e.Config.RelaysToWindows():
		r.Detail += "; update the older side, and restart the agent on Windows"
		return r
	}
	// Reloading would not do: it keeps the daemon that runs.
	return r.fixedBy("Restart the agent; a vault locks, and keys added by hand are dropped", func(ctx context.Context) error {
		if err := e.sys.SSHush(ctx, "stop"); err != nil {
			return err
		}
		return e.start(ctx)
	})
}

// locked reports that the agent cannot say which keys it has.
func locked(a AgentInfo) bool { return a.Backend.Mode == "vault" && a.Backend.VaultLocked }

// keysUnknown is the result of a check that needs the agent's keys when they
// are not known.
func keysUnknown(a AgentInfo) (Result, bool) {
	switch {
	case a.Err != nil:
		return skip("the agent is not running"), true
	case locked(a):
		return skip("the vault is locked"), true
	case a.KeysErr != nil:
		return skip("the agent did not list its keys: %v", a.KeysErr), true
	}
	return Result{}, false
}

func (e *env) agentKeys(context.Context) Result {
	a := e.agent()
	if a.Err == nil && !locked(a) && a.KeysErr != nil {
		return fail("the agent did not list its keys: %v", a.KeysErr)
	}
	if r, unknown := keysUnknown(a); unknown {
		return r
	}
	if len(a.Keys) == 0 {
		return warn("no keys loaded")
	}
	return ok("%s loaded", plural(len(a.Keys), "key"))
}

func (e *env) agentSign(context.Context) Result {
	a := e.agent()
	if r, unknown := keysUnknown(a); unknown {
		return r
	}
	if len(a.Keys) == 0 {
		return skip("no keys loaded")
	}
	// Not one that would have to be touched.
	i := slices.IndexFunc(a.Keys, func(k *sshagent.Key) bool { return !openssh.IsSKType(agent.BaseKey(k).Type()) })
	if i < 0 {
		return skip("every key is in a security key, which would have to be touched")
	}
	k := a.Keys[i]
	if err := e.sys.Sign(e.SocketPath, k); err != nil {
		return fail("could not sign with %s: %v", k.Comment, err)
	}
	return ok("signed with %s", k.Comment)
}

// agentLogin does what 'sshush selftest --extended' does: logs in over SSH to
// a temporary sshush server on 127.0.0.1 with the agent's key. Nothing leaves
// the machine.
func (e *env) agentLogin(context.Context) Result {
	a := e.agent()
	if r, unknown := keysUnknown(a); unknown {
		return r
	}
	if len(a.Keys) == 0 {
		return skip("no keys loaded")
	}
	if !slices.ContainsFunc(a.Keys, func(k *sshagent.Key) bool { return !openssh.IsSKType(agent.BaseKey(k).Type()) }) {
		return skip("every key is in a security key, which would have to be touched")
	}
	c := e.sys.Login(e.SocketPath)
	detail := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(c.Detail, "✗ "), "  ✓"))
	switch c.Status {
	case selftest.OK:
		return ok("%s, on a temporary sshush server on this machine", detail)
	case selftest.Warn:
		return warn("%s", detail)
	}
	return fail("could not log in over SSH to a temporary sshush server on this machine: %s", detail)
}

func (e *env) tooManyKeys(context.Context) Result {
	a := e.agent()
	if r, unknown := keysUnknown(a); unknown {
		return r
	}
	if len(a.Keys) <= maxAuthTries {
		return ok("%s, few enough for any server", plural(len(a.Keys), "key"))
	}
	return warn("%d keys are loaded, and ssh offers every one: a server may give up first (\"Too many authentication failures\"). "+
		"For such a host, set IdentitiesOnly yes and IdentityFile to the key's .pub file in ~/.ssh/config", len(a.Keys))
}

func (e *env) pendingKeys(context.Context) Result {
	a := e.agent()
	if a.Err != nil {
		return skip("the agent is not running")
	}
	if len(a.Pending) == 0 {
		return ok("none")
	}
	var lines []string
	var encrypted []agent.PendingKey
	for _, p := range a.Pending {
		what := p.Reason
		if p.Reason == agent.PendingEncrypted {
			encrypted = append(encrypted, p)
			what = "needs its passphrase"
		} else if p.Detail != "" {
			what += ": " + p.Detail
		}
		lines = append(lines, utils.DisplayPath(p.Path)+" ("+what+")")
	}
	r := warn("%s not loaded: %s", plural(len(lines), "key file"), strings.Join(lines, "; "))
	if len(encrypted) == 0 {
		return r
	}
	if e.UnlockPending == nil {
		r.Detail += ". Run 'sshush unlock-key --all'"
		return r
	}
	return r.fixedBy(fmt.Sprintf("Unlock %s, asking for the passphrase", plural(len(encrypted), "key")), func(ctx context.Context) error {
		return e.UnlockPending(ctx, encrypted)
	})
}

func (e *env) checksum(context.Context) Result {
	sum, err := e.sys.Checksum()
	switch {
	case errors.Is(err, version.ErrChecksumMismatch):
		return fail("%v. Reinstall sshush from its release page", err)
	case err != nil:
		return skip("could not be checked: %v", err)
	case sum.Verified:
		return ok("%s", sum.Message)
	}
	return skip("%s", sum.Message)
}

// loaded reports whether the agent holds pub.
func loaded(a AgentInfo, pub ssh.PublicKey) bool {
	fp := ssh.FingerprintSHA256(pub)
	for _, k := range a.Keys {
		if ssh.FingerprintSHA256(k) == fp {
			return true
		}
	}
	return false
}
