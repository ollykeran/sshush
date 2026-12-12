// Package doctor finds what keeps ssh from using sshush: another agent in the
// way, a Git that runs an ssh that cannot reach it, a variable left pointing
// somewhere else. Each check explains what it found in a sentence and, where
// something can be done about it, offers a fix. Checks only look: nothing
// changes until a fix is applied, and the front ends (the CLI, the TUI and the
// tray) ask before they apply one.
//
// What the checks look at is behind [System], so that they are tested on every
// OS against a machine made up for the test.
package doctor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/version"
)

// Status is how a check came out.
type Status string

// The statuses, as JSON has them.
const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip" // it does not apply here, or could not be told
)

// severity orders results, the worst first.
func (s Status) severity() int { return slices.Index([]Status{Fail, Warn, OK, Skip}, s) }

// checkTimeout is how long one check may take.
const checkTimeout = 2 * time.Second

// loginTimeout is how long the SSH login may take: starting a server, then
// logging in to it, each of which selftest gives a few seconds.
const loginTimeout = 15 * time.Second

// Fix is what can be done about what a check found.
type Fix struct {
	// Describe says what applying it does, as an instruction.
	Describe string
	// NeedsAdmin is set when only an administrator can do it.
	NeedsAdmin bool
	// Apply does it. A fix that has Console instead is an sshush command that
	// talks to the user, so it runs in a window of its own.
	Apply   func(ctx context.Context) error
	Console []string
}

// Result is what a check found.
type Result struct {
	Status Status
	Detail string
	Fix    *Fix
}

// Check is one thing to look at.
type Check struct {
	ID, Title string
	Run       func(ctx context.Context) Result
	// Asked is set on a check that runs only when somebody asked for it, since
	// it uses a key, the network or another program at some length.
	Asked bool
	// Timeout, when set, is how long it may take instead of checkTimeout.
	Timeout time.Duration
}

// Finding is a check and its result.
type Finding struct {
	ID, Title string
	Result
}

// Report is what every check found, the worst first.
type Report []Finding

// Count is how many findings have status s.
func (r Report) Count(s Status) int {
	n := 0
	for _, f := range r {
		if f.Status == s {
			n++
		}
	}
	return n
}

// Find returns the finding of the check id.
func (r Report) Find(id string) (Finding, bool) {
	i := slices.IndexFunc(r, func(f Finding) bool { return f.ID == id })
	if i < 0 {
		return Finding{}, false
	}
	return r[i], true
}

// Options say what to look at, and for whom.
type Options struct {
	System System
	// Config is the loaded config, and SocketPath where its agent listens.
	Config     config.Config
	SocketPath string
	// ProcessEnv is set when this process's environment is the user's shell's,
	// as the CLI's is and the tray's is not.
	ProcessEnv bool
	// Background leaves out the checks that run only when asked for.
	Background bool
	// UnlockPending asks for the passphrases of key files that need one, and
	// loads them. Nil when the front end cannot ask.
	UnlockPending func(ctx context.Context, pending []agent.PendingKey) error
}

// Checks are the checks o asks for. They share what they learn from the agent,
// so get them anew for each run.
func Checks(o Options) []Check {
	e := &env{Options: o, sys: o.System}
	e.agent = sync.OnceValue(func() AgentInfo { return e.sys.Agent(e.SocketPath) })
	all := []Check{
		{ID: "agent.running", Title: "Agent", Run: e.agentRunning},
		{ID: "agent.version", Title: "Agent version", Run: e.agentVersion},
		{ID: "agent.keys", Title: "Loaded keys", Run: e.agentKeys},
		{ID: "agent.memory", Title: "Memory protection", Run: e.agentMemory},
		{ID: "agent.sign", Title: "Signing", Run: e.agentSign, Asked: true},
		{ID: "agent.login", Title: "SSH login", Run: e.agentLogin, Asked: true, Timeout: loginTimeout},
		{ID: "win.sshagent-service", Title: "Windows ssh-agent service", Run: e.service},
		{ID: "win.sshagent-keys", Title: "Keys left in the Windows ssh-agent", Run: e.serviceKeys},
		{ID: "win.pageant-owner", Title: "Pageant", Run: e.pageantOwner},
		{ID: "win.pipe-owner", Title: "Agent pipe", Run: e.pipeOwner},
		{ID: "env.ssh_auth_sock", Title: "SSH_AUTH_SOCK", Run: e.authSock},
		{ID: "git.ssh", Title: "Git's ssh", Run: e.gitSSH},
		{ID: "git.signing", Title: "Git commit signing", Run: e.gitSigning},
		{ID: "ssh.config", Title: "ssh config", Run: e.sshConfig},
		{ID: "ssh.too-many-keys", Title: "Number of keys", Run: e.tooManyKeys},
		{ID: "keys.pending", Title: "Key files not loaded", Run: e.pendingKeys},
		{ID: "hw.fido", Title: "Security keys", Run: e.device(hw.KindFIDO)},
		{ID: "hw.tpm", Title: "TPM", Run: e.device(hw.KindTPM)},
		{ID: "hw.cards", Title: "Smartcards", Run: e.device(hw.KindCard)},
		{ID: "wsl.distros", Title: "WSL", Run: e.wslDistros, Asked: true},
		{ID: "wsl.relay", Title: "Relay to Windows", Run: e.wslRelay},
		{ID: "ide.vscode", Title: "VS Code", Run: e.vscode},
		{ID: "binaries.checksum", Title: "Binary checksum", Run: e.checksum, Asked: true},
	}
	if !o.Background {
		return all
	}
	return slices.DeleteFunc(all, func(c Check) bool { return c.Asked })
}

// env is what the checks of one run share.
type env struct {
	Options
	sys   System
	agent func() AgentInfo
}

func (e *env) windows() bool { return e.sys.OS() == "windows" }

// Run runs every check in o.
func Run(ctx context.Context, o Options) Report { return run(ctx, Checks(o), checkTimeout) }

// RunOne runs the check id alone.
func RunOne(ctx context.Context, o Options, id string) (Finding, error) {
	for _, c := range Checks(o) {
		if c.ID == id {
			return run(ctx, []Check{c}, checkTimeout)[0], nil
		}
	}
	return Finding{}, fmt.Errorf("no check is called %q", id)
}

// run runs checks side by side, each for at most timeout or its own Timeout.
// One that does not end in time is left behind.
func run(ctx context.Context, checks []Check, timeout time.Duration) Report {
	report := make(Report, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() {
			timeout := cmp.Or(c.Timeout, timeout)
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			done := make(chan Result, 1)
			go func() {
				defer func() {
					if p := recover(); p != nil {
						done <- Result{Status: Skip, Detail: fmt.Sprintf("the check itself failed: %v", p)}
					}
				}()
				done <- c.Run(ctx)
			}()
			var r Result
			select {
			case r = <-done:
			case <-ctx.Done():
				r = Result{Status: Warn, Detail: fmt.Sprintf("no answer within %s", timeout)}
			}
			report[i] = Finding{ID: c.ID, Title: c.Title, Result: r}
		})
	}
	wg.Wait()
	slices.SortStableFunc(report, func(a, b Finding) int { return cmp.Compare(a.Status.severity(), b.Status.severity()) })
	return report
}

// ErrInWindow reports that a fix goes on in a window of its own, so whether it
// worked is not known yet.
var ErrInWindow = errors.New("it continues in the window that opened; run doctor again when that is done")

// Apply applies f's fix. One only an administrator can do is done by an
// elevated sshush, after Windows has asked the user.
func Apply(ctx context.Context, sys System, f Finding) error {
	switch {
	case f.Fix == nil:
		return fmt.Errorf("%s has no fix to apply", f.ID)
	case f.Fix.Console != nil:
		if err := sys.Console(f.Fix.NeedsAdmin, f.Fix.Console...); err != nil {
			return err
		}
		return ErrInWindow
	case f.Fix.NeedsAdmin && !sys.IsElevated():
		return sys.RunElevated(ctx, ElevatedArgs(f.ID)...)
	}
	return f.Fix.Apply(ctx)
}

// ElevatedArgs are the arguments of the elevated sshush that applies the fix
// of the check id.
func ElevatedArgs(id string) []string {
	return []string{"doctor", "--fix=" + id, "--elevated", "--no-color"}
}

// jsonReport is the report as JSON has it.
type jsonReport struct {
	Version string        `json:"version"`
	Results []jsonFinding `json:"results"`
}

type jsonFinding struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Status Status   `json:"status"`
	Detail string   `json:"detail"`
	Fix    *jsonFix `json:"fix,omitempty"`
}

type jsonFix struct {
	Describe   string `json:"describe"`
	NeedsAdmin bool   `json:"needs_admin"`
}

// JSON is the report for a program to read.
func (r Report) JSON() any {
	out := jsonReport{Version: version.Version, Results: []jsonFinding{}}
	for _, f := range r {
		j := jsonFinding{ID: f.ID, Title: f.Title, Status: f.Status, Detail: f.Detail}
		if f.Fix != nil {
			j.Fix = &jsonFix{f.Fix.Describe, f.Fix.NeedsAdmin}
		}
		out.Results = append(out.Results, j)
	}
	return out
}

func ok(format string, args ...any) Result   { return Result{OK, fmt.Sprintf(format, args...), nil} }
func warn(format string, args ...any) Result { return Result{Warn, fmt.Sprintf(format, args...), nil} }
func fail(format string, args ...any) Result { return Result{Fail, fmt.Sprintf(format, args...), nil} }
func skip(format string, args ...any) Result { return Result{Skip, fmt.Sprintf(format, args...), nil} }

// fixedBy adds a fix to r.
func (r Result) fixedBy(describe string, apply func(ctx context.Context) error) Result {
	r.Fix = &Fix{Describe: describe, Apply: apply}
	return r
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
