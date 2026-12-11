// Command sshush-sign signs git's commits and tags with a key the agent has. It
// takes the place of ssh-keygen as git's gpg.ssh.program, and reaches the agent
// where that cannot: from Git Bash, an editor, or a window with no
// SSH_AUTH_SOCK.
package main

import (
	"fmt"
	"os"

	"github.com/ollykeran/sshush/internal/harden"
	"github.com/ollykeran/sshush/internal/sshsig"
	"github.com/ollykeran/sshush/internal/version"
)

func main() {
	// It may handle passphrases: not fatal, as one easier to read beats none.
	_ = harden.Client()
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.Line("sshush-sign"))
		return
	}
	os.Exit(sshsig.Main(os.Args[1:]))
}
