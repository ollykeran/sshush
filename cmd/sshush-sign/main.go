// Command sshush-sign signs git's commits and tags with a key the agent has. It
// takes the place of ssh-keygen as git's gpg.ssh.program, and reaches the agent
// where that cannot: from Git Bash, an editor, or a window with no
// SSH_AUTH_SOCK.
package main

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
	"github.com/ollykeran/sshush/internal/sshsig"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/version"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.Line("sshush-sign"))
		return
	}
	err := sshsig.Run(os.Args[1:], sshsig.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}, open)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode()) // ssh-keygen has said why
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshush-sign: "+err.Error())
		os.Exit(1)
	}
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
