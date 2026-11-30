// Package gitsign has git sign commits and tags with an SSH key the agent has.
package gitsign

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/sshsig"
	ssh "golang.org/x/crypto/ssh"
)

// Git runs git with args and returns what it printed.
type Git func(ctx context.Context, args ...string) (string, error)

// LocalGit runs the git on PATH.
func LocalGit(ctx context.Context, args ...string) (string, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return "", errors.New("git is not on PATH")
	}
	cmd := exec.CommandContext(ctx, git, args...)
	platform.HideWindow(cmd)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		err = fmt.Errorf("git: %s", strings.TrimSpace(string(exit.Stderr)))
	}
	return string(out), err
}

// get is a setting, or "" when it is not set. where is arguments before --get.
func (g Git) get(ctx context.Context, key string, where ...string) string {
	out, err := g(ctx, append(append([]string{"config"}, where...), "--get", key)...)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// Options are what to set up.
type Options struct {
	Key ssh.PublicKey
	// Local sets up the repository git runs in, rather than all of the user's.
	Local bool
	// Commits has every commit signed without -S.
	Commits bool
	// Program is gpg.ssh.program, or "" to leave it.
	Program string
}

func (o Options) scope() string {
	if o.Local {
		return "--local"
	}
	return "--global"
}

// Setting is one of git's, as it is and as it becomes.
type Setting struct{ Key, Old, New string }

// Plan is what is to be changed.
type Plan struct {
	Scope    string
	Settings []Setting
	// Signers is the file of allowed signers, and Line what is added to it, or
	// "" when it is there.
	Signers, Line string
}

// Changes are the settings that change.
func (p Plan) Changes() []Setting {
	var out []Setting
	for _, s := range p.Settings {
		if s.Old != s.New {
			out = append(out, s)
		}
	}
	return out
}

// Replaces reports whether something the user had set is replaced.
func (p Plan) Replaces() bool {
	for _, s := range p.Changes() {
		if s.Old != "" {
			return true
		}
	}
	return false
}

// Lines describes what is to be changed.
func (p Plan) Lines() []string {
	var out []string
	for _, s := range p.Changes() {
		line := s.Key + " = " + s.New
		if s.Old != "" {
			line += "   (was " + s.Old + ")"
		}
		out = append(out, line)
	}
	if p.Line != "" {
		out = append(out, "to "+p.Signers+" is added: "+p.Line)
	}
	return out
}

// Literal is key as user.signingkey has it: the key itself, for which the agent
// is asked, rather than a file.
func Literal(key ssh.PublicKey) string {
	return "key::" + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// DefaultSigners is where the allowed signers go when git names no file.
func DefaultSigners() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "git", "allowed_signers"), nil
}

// executable is this program; tests replace it.
var executable = os.Executable

// Program is the sshush-sign that comes with this program, else on Windows the
// ssh-keygen that can use the agent's pipe, else "".
func Program() string {
	name := "sshush-sign"
	if goruntime.GOOS == "windows" {
		name += ".exe"
	}
	if self, err := executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), name)
		if strings.Contains(strings.ToLower(self), `\windowsapps\`) {
			// A package's own folder is another one after each update. The
			// alias in this one stays, and is sshush's, which signs too.
			p = filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WindowsApps", "sshush.exe")
		}
		if _, err := os.Lstat(p); err == nil {
			return filepath.ToSlash(p)
		}
	}
	if goruntime.GOOS == "windows" {
		return KeygenProgram()
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// KeygenProgram is the ssh-keygen to use in place of sshush-sign, or "" for
// git's own choice.
func KeygenProgram() string {
	p, err := sshsig.Keygen()
	if err != nil || goruntime.GOOS != "windows" {
		return ""
	}
	return filepath.ToSlash(p)
}

// MakePlan works out what o changes.
func MakePlan(ctx context.Context, git Git, o Options) (Plan, error) {
	if _, err := git(ctx, "--version"); err != nil {
		return Plan{}, err
	}
	if o.Local {
		if _, err := git(ctx, "rev-parse", "--git-dir"); err != nil {
			return Plan{}, errors.New("this is not a git repository; leave out --local, or go to one")
		}
	}
	email := git.get(ctx, "user.email")
	if email == "" {
		return Plan{}, errors.New("git does not know your email; set it with 'git config --global user.email you@example.com'")
	}
	if strings.ContainsAny(email, " \t\",*?!#") {
		return Plan{}, fmt.Errorf("git's user.email, %q, cannot be in a file of allowed signers", email)
	}
	p := Plan{Scope: o.scope()}
	set := func(key, value string) {
		p.Settings = append(p.Settings, Setting{key, git.get(ctx, key, p.Scope), value})
	}
	set("gpg.format", "ssh")
	set("user.signingkey", Literal(o.Key))
	if o.Program != "" {
		set("gpg.ssh.program", o.Program)
	}
	if o.Commits {
		set("commit.gpgsign", "true")
	}
	p.Signers = git.get(ctx, "gpg.ssh.allowedSignersFile", "--type=path")
	if p.Signers == "" {
		var err error
		if p.Signers, err = DefaultSigners(); err != nil {
			return Plan{}, err
		}
		p.Signers = filepath.ToSlash(p.Signers)
		set("gpg.ssh.allowedSignersFile", p.Signers)
	}
	f, err := config.ReadTextFile(p.Signers)
	if err != nil {
		return Plan{}, fmt.Errorf("%s: %w", p.Signers, err)
	}
	if !Allowed(f.Text, email, o.Key) {
		p.Line = email + ` namespaces="git" ` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(o.Key)))
	}
	return p, nil
}

// Allowed reports whether signers, a file of allowed signers, has key as one of
// email's. Patterns are not looked into.
func Allowed(signers, email string, key ssh.PublicKey) bool {
	blob := strings.Fields(string(ssh.MarshalAuthorizedKey(key)))[1]
	for line := range strings.Lines(signers) {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		for _, principal := range strings.Split(strings.Trim(f[0], `"`), ",") {
			if !strings.EqualFold(principal, email) {
				continue
			}
			for _, w := range f[1:] {
				if w == blob {
					return true
				}
			}
		}
	}
	return false
}

// Apply makes the changes. The file comes first: a setting that names one that
// is missing would fail every verification.
func (p Plan) Apply(ctx context.Context, git Git) error {
	if p.Line != "" {
		f, err := config.ReadTextFile(p.Signers)
		if err != nil {
			return err
		}
		text := f.Text
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		if err := os.MkdirAll(filepath.Dir(p.Signers), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p.Signers, f.Bytes(text+p.Line+"\n"), 0o644); err != nil {
			return err
		}
	}
	for _, s := range p.Changes() {
		if _, err := git(ctx, "config", p.Scope, s.Key, s.New); err != nil {
			return fmt.Errorf("set %s: %w", s.Key, err)
		}
	}
	return nil
}

// Status is how git signs now.
type Status struct {
	Format, SigningKey, Program, Signers, Email string
	Commits                                     bool
	// Key is the key git signs with, nil when SigningKey names none.
	Key ssh.PublicKey
	// Allowed reports that Signers has it.
	Allowed bool
}

// Look reads how git signs where it runs.
func Look(ctx context.Context, git Git) (Status, error) {
	if _, err := git(ctx, "--version"); err != nil {
		return Status{}, err
	}
	s := Status{
		Format:     git.get(ctx, "gpg.format"),
		SigningKey: git.get(ctx, "user.signingkey"),
		Program:    git.get(ctx, "gpg.ssh.program"),
		Signers:    git.get(ctx, "gpg.ssh.allowedSignersFile", "--type=path"),
		Email:      git.get(ctx, "user.email"),
		Commits:    git.get(ctx, "commit.gpgsign", "--type=bool") == "true",
	}
	literal := strings.TrimPrefix(s.SigningKey, "key::")
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(literal)); err == nil {
		s.Key = pub
	} else if path := git.get(ctx, "user.signingkey", "--type=path"); path != "" {
		s.Key, _ = sshsig.PublicKey(path)
	}
	if s.Key != nil && s.Signers != "" {
		if f, err := config.ReadTextFile(s.Signers); err == nil {
			s.Allowed = Allowed(f.Text, s.Email, s.Key)
		}
	}
	return s, nil
}
