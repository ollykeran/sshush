// Package forge adds public keys to GitHub and GitLab accounts, with the sites'
// own command-line programs: they hold the user's tokens, and sshush never sees
// one.
package forge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ollykeran/sshush/internal/platform"
	ssh "golang.org/x/crypto/ssh"
)

// Site is where a key is added.
type Site struct {
	Name    string
	Program string
	// URL is the page to add a key on by hand.
	URL string
	// args are the arguments that add the key in file.
	args func(file, title string, signing bool) []string
	// scope is how to let the program add keys.
	scope string
}

// The sites there are.
var (
	GitHub = Site{
		Name: "GitHub", Program: "gh", URL: "https://github.com/settings/ssh/new",
		args: func(file, title string, signing bool) []string {
			kind := "authentication"
			if signing {
				kind = "signing"
			}
			return []string{"ssh-key", "add", file, "--title", title, "--type", kind}
		},
		scope: "gh auth refresh -h github.com -s admin:public_key,admin:ssh_signing_key",
	}
	GitLab = Site{
		Name: "GitLab", Program: "glab", URL: "https://gitlab.com/-/user_settings/ssh_keys",
		args: func(file, title string, signing bool) []string {
			a := []string{"ssh-key", "add", file, "--title", title}
			if signing {
				a = append(a, "--usage-type", "signing")
			}
			return a
		},
		scope: "glab auth login",
	}
)

// Runner runs a program and returns all it printed.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// Local runs the program on PATH.
func Local(ctx context.Context, name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	platform.HideWindow(cmd)
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "GH_PROMPT_DISABLED=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ErrByHand reports that the site's program is not installed, or not signed in,
// so that the key is the user's to add on the site's page.
var ErrByHand = errors.New("the key is to be added on the site's page")

// Ready reports whether the site's program is there and signed in.
func (s Site) Ready(ctx context.Context, run Runner) bool {
	_, err := run(ctx, s.Program, "auth", "status")
	return err == nil
}

// Line is pub as it is pasted into the site's page.
func Line(pub ssh.PublicKey, comment string) string {
	return strings.TrimSpace(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + oneLine(comment))
}

// Title is what a key is called on the site.
func Title(comment string) string {
	if c := oneLine(comment); c != "" {
		return c + " (sshush)"
	}
	return "sshush"
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
}

// Add adds pub to the account the site's program is signed in to, to sign in
// with or, with signing, to sign commits with.
func (s Site) Add(ctx context.Context, run Runner, pub ssh.PublicKey, comment string, signing bool) error {
	if !s.Ready(ctx, run) {
		return ErrByHand
	}
	f, err := os.CreateTemp("", "sshush-*.pub")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(Line(pub, comment) + "\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	out, err := run(ctx, s.Program, s.args(f.Name(), Title(comment), signing)...)
	if err == nil {
		return nil
	}
	why := oneLine(out)
	if why == "" {
		why = err.Error()
	}
	if l := strings.ToLower(why); strings.Contains(l, "scope") || strings.Contains(l, "404") || strings.Contains(l, "403") {
		return fmt.Errorf("%s may not add keys yet; let it with '%s', then try again (it said: %s)", s.Program, s.scope, why)
	}
	return fmt.Errorf("%s: %s", s.Program, why)
}
