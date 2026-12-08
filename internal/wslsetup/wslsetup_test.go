package wslsetup

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/doctor"
)

func machine() Machine {
	return Machine{Arch: "x86_64", Home: "/home/me", Shell: "bash", RC: "/home/me/.bashrc", Windows: "/mnt/c/Tools/it's here/sshush.exe"}
}

// Set up and removed again, a startup file is what it was.
func TestSnippet_comesOutAgain(t *testing.T) {
	for _, old := range []string{"", "a\n", "a", "a\n\nb\n", "a\n\n"} {
		in, err := withSnippet(old, machine().snippet())
		if err != nil {
			t.Fatal(err)
		}
		again, err := withSnippet(in, machine().snippet())
		if err != nil || again != in {
			t.Errorf("%q: set up twice is %q, want %q", old, again, in)
		}
		out, err := withoutSnippet(in)
		if err != nil {
			t.Fatal(err)
		}
		// A last line with no end of its own gets one.
		if want := old; out != want && out != want+"\n" {
			t.Errorf("%q came out as %q", old, out)
		}
	}
}

func TestSnippet_replacesAnOldOneWhereItIs(t *testing.T) {
	old := "before\n" + beginMark + "\nold\n" + endMark + "\nafter\n"
	got, err := withSnippet(old, "new\n")
	if err != nil || got != "before\nnew\nafter\n" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestSnippet_withNoEndIsLeftAlone(t *testing.T) {
	broken := "a\n" + beginMark + "\nb\n"
	if _, err := withSnippet(broken, "x"); err == nil {
		t.Error("set up over it")
	}
	if _, err := withoutSnippet(broken); err == nil {
		t.Error("removed it")
	}
}

func TestDiff(t *testing.T) {
	c := Change{Machine: Machine{RC: "/rc", Old: []byte("1\n2\n3\n4\n")}, New: []byte("1\n2\n3\nnew\n4\n")}
	if got, want := c.Diff(), "--- /rc\n+++ /rc\n 2\n 3\n+new\n 4\n"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	c.New = c.Old
	if c.Diff() != "" {
		t.Error("no change has a diff")
	}
	c.Old = nil
	if got := c.Diff(); strings.Contains(got, "\n-") || !strings.Contains(got, "+4") {
		t.Errorf("a new file: %s", got)
	}
}

func TestParseLook(t *testing.T) {
	m, err := parseLook("arch x86_64\r\nhome /home/me\nshell zsh\nsystemd yes\nunit yes\nrc /home/me/.zshrc\nold YQo=\nwindows /mnt/c/a b/sshush.exe\n")
	if err != nil || m.Shell != "zsh" || !m.Systemd || !m.HasUnit || string(m.Old) != "a\n" || m.Windows != "/mnt/c/a b/sshush.exe" {
		t.Errorf("%+v, %v", m, err)
	}
	if _, err := parseLook("home /home/me\nrc /home/me/.zshrc\nwindows \n"); err == nil || !strings.Contains(err.Error(), "sshush.exe") {
		t.Errorf("no Windows drives: %v", err)
	}
	if _, err := parseLook(""); err == nil {
		t.Error("nothing was taken")
	}
}

func TestRelayBinary(t *testing.T) {
	dir := t.TempDir()
	if _, err := relayBinary(dir, "riscv64"); err == nil {
		t.Error("an unknown machine was taken")
	}
	if _, err := relayBinary(dir, "x86_64"); err == nil {
		t.Error("a missing relay was taken")
	}
	if err := os.WriteFile(filepath.Join(dir, "sshush-wsl-relay-linux-amd64"), []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := relayBinary(dir, "x86_64"); err == nil {
		t.Error("something else was taken for the relay")
	}
}

// here runs what is meant for a distro on this machine instead.
type here struct {
	doctor.System
	env []string
}

func (h here) Output(ctx context.Context, stdin, _ string, _ ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-s")
	cmd.Env, cmd.Stdin = h.env, strings.NewReader(stdin)
	out, err := cmd.Output()
	return string(out), err
}

// fakeRelay notes what it is run with.
const fakeRelay = `#!/bin/sh
echo "$@" >>"$HOME/ran"
[ "$1" = start ] && echo "SSH_AUTH_SOCK=/the/sock; export SSH_AUTH_SOCK"
exit 0
`

func distroHome(t *testing.T) (here, Machine) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the scripts are for Linux")
	}
	home := t.TempDir()
	sys := here{env: []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}}
	m := machine()
	m.Home, m.RC = home, filepath.Join(home, ".bashrc")
	m.Old = []byte("# mine\nexport A='1'\n")
	if err := os.WriteFile(m.RC, m.Old, 0o644); err != nil {
		t.Fatal(err)
	}
	return sys, m
}

func apply(t *testing.T, sys here, m Machine, o Options) Change {
	t.Helper()
	c, err := m.plan(o)
	if err != nil {
		t.Fatal(err)
	}
	c.Distro, c.binary = "test", []byte(fakeRelay)
	if err := c.Apply(context.Background(), sys); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestApplyAndRemove(t *testing.T) {
	sys, m := distroHome(t)
	// The startup file is often a link into a repository.
	real := filepath.Join(m.Home, "dotfiles-bashrc")
	if err := os.Rename(m.RC, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, m.RC); err != nil {
		t.Fatal(err)
	}
	c := apply(t, sys, m, Options{})
	bin := filepath.Join(m.Home, ".local", "bin", "sshush-wsl-relay")
	if got, err := os.ReadFile(bin); err != nil || string(got) != fakeRelay {
		t.Errorf("relay: %q, %v", got, err)
	}
	if got, _ := os.ReadFile(real); !bytes.Equal(got, c.New) {
		t.Errorf("startup file: %q", got)
	}
	if fi, err := os.Lstat(m.RC); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	ran, _ := os.ReadFile(filepath.Join(m.Home, "ran"))
	if got, want := string(ran), "version\nstop\nstart --windows-sshush "+m.Windows+"\n"; got != want {
		t.Errorf("ran %q, want %q", got, want)
	}
	if left, _ := filepath.Glob(filepath.Join(m.Home, ".local", "bin", ".sshush*")); len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}

	m.Old = c.New
	text, err := withoutSnippet(string(m.Old))
	if err != nil {
		t.Fatal(err)
	}
	if err := (Change{Distro: "test", Machine: m, New: []byte(text)}).Remove(context.Background(), sys); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(real); string(got) != "# mine\nexport A='1'\n" {
		t.Errorf("after removing: %q", got)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Errorf("the relay is still there: %v", err)
	}
}

// What the user agreed to is a change to the file as it was.
func TestApply_aFileThatChangedMeanwhileIsLeftAlone(t *testing.T) {
	sys, m := distroHome(t)
	c, err := m.plan(Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.Distro, c.binary = "test", []byte(fakeRelay)
	if err := os.WriteFile(m.RC, []byte("other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), sys); err == nil || !strings.Contains(err.Error(), "changed meanwhile") {
		t.Errorf("err = %v", err)
	}
	if got, _ := os.ReadFile(m.RC); string(got) != "other\n" {
		t.Errorf("the file is %q", got)
	}
	if _, err := os.Stat(filepath.Join(m.Home, ".local", "bin", "sshush-wsl-relay")); !os.IsNotExist(err) {
		t.Error("the relay was installed all the same")
	}
}

// A relay that does not run there must not be left half set up.
func TestApply_aRelayThatDoesNotRunChangesNothing(t *testing.T) {
	sys, m := distroHome(t)
	c, err := m.plan(Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.Distro, c.binary = "test", []byte("#!/bin/sh\nexit 1\n")
	if c.Apply(context.Background(), sys) == nil {
		t.Error("it worked")
	}
	if got, _ := os.ReadFile(m.RC); !bytes.Equal(got, m.Old) {
		t.Errorf("the startup file is %q", got)
	}
}

func TestApply_newStartupFile(t *testing.T) {
	sys, m := distroHome(t)
	m.Shell, m.Old = "fish", nil
	m.RC = filepath.Join(m.Home, ".config", "fish", "conf.d", "sshush-wsl-relay.fish")
	c := apply(t, sys, m, Options{})
	if got, _ := os.ReadFile(m.RC); !bytes.Equal(got, c.New) {
		t.Errorf("startup file: %q", got)
	}
	m.Old = c.New
	if err := (Change{Distro: "test", Machine: m}).Remove(context.Background(), sys); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.RC); !os.IsNotExist(err) {
		t.Errorf("fish's file is still there: %v", err)
	}
}

// The shells that read the snippet take it, and what it sets and defines works.
func TestSnippet_inTheShell(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "dash", "fish"} {
		t.Run(sh, func(t *testing.T) {
			sys, m := distroHome(t)
			bin, err := exec.LookPath(sh)
			if err != nil {
				t.Skip(sh + " is not here")
			}
			m.Shell = sh
			dir := filepath.Join(m.Home, ".local", "bin")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			relay := fakeRelay
			if sh == "fish" {
				relay = strings.Replace(relay, "SSH_AUTH_SOCK=/the/sock; export SSH_AUTH_SOCK", "set -gx SSH_AUTH_SOCK /the/sock", 1)
			}
			if err := os.WriteFile(filepath.Join(dir, "sshush-wsl-relay"), []byte(relay), 0o755); err != nil {
				t.Fatal(err)
			}
			script := m.snippet() + "\nenv | grep SSH_AUTH_SOCK\nsshush list --json\n"
			cmd := exec.Command(bin)
			cmd.Stdin = strings.NewReader(script)
			// No sshush of this machine's may be found.
			cmd.Env = []string{"HOME=" + sys.env[0][len("HOME="):], "PATH=/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "SSH_AUTH_SOCK=/the/sock") {
				t.Errorf("%v: %s", err, out)
			}
			ran, _ := os.ReadFile(filepath.Join(m.Home, "ran"))
			if want := "run --windows-sshush " + m.Windows + " -- list --json\n"; !strings.HasSuffix(string(ran), want) {
				t.Errorf("ran %q, want %q at the end", ran, want)
			}
		})
	}
}

func TestLook(t *testing.T) {
	sys, m := distroHome(t)
	// wslpath is only in WSL.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wslpath"), []byte("#!/bin/sh\necho \"/mnt/c/$3\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sys.env[1] = "PATH=" + dir + ":" + os.Getenv("PATH")
	got, err := look(context.Background(), sys, "test", `C:\it's`)
	if err != nil {
		t.Fatal(err)
	}
	if got.Home != m.Home || got.Shell == "" || got.Windows != `/mnt/c/C:\it's` || got.HasUnit {
		t.Errorf("%+v", got)
	}
	u := filepath.Join(m.Home, ".config", "systemd", "user")
	if err := os.MkdirAll(u, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u, unitName), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := look(context.Background(), sys, "test", `C:\`); err != nil || !got.HasUnit {
		t.Errorf("a unit there: %+v, %v", got, err)
	}
}

type lister struct {
	doctor.System
	said string
}

func (l lister) LookPath(string) (string, error) { return "wsl.exe", nil }
func (l lister) Output(context.Context, string, string, ...string) (string, error) {
	return l.said, nil
}

func TestList(t *testing.T) {
	got, err := List(context.Background(), lister{said: "Debian\r\nOracleLinux_9\r\ndocker-desktop\r\npodman-machine-default\r\n--odd\r\n\r\n"})
	if err != nil || strings.Join(got, ",") != "Debian,OracleLinux_9" {
		t.Errorf("%q, %v", got, err)
	}
}
