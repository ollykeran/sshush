package sshsig

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/transport"
)

// Wanted reports whether args, a program's less its name, are git's to its
// gpg.ssh.program. sshush itself is that where sshush-sign cannot be: a Store
// package can have an alias for one of its programs only.
func Wanted(args []string) bool { return len(args) > 0 && args[0] == "-Y" }

// Main is the program sshush-sign with args. It returns the exit status.
func Main(args []string) int {
	err := Run(args, Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}, open)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode() // ssh-keygen has said why
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshush-sign: "+err.Error())
		return 1
	}
	return 0
}

// open connects to the agent the config names. The config is the user's own:
// one in the repository git runs this in has no say.
func open() (*agent.Session, error) {
	var cfg *config.Config
	if c, err := config.LoadConfig(runtime.ResolveDaemonConfigPath()); err == nil {
		cfg = &c
	}
	path, err := runtime.ResolveSocketPath(cfg)
	if err != nil {
		return nil, err
	}
	if cfg == nil && goruntime.GOOS == "windows" && !transport.IsPipe(path) {
		path = platform.DefaultSocketPath() // the variable is Git Bash's
	}
	return agent.Open(path)
}
