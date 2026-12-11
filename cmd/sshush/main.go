package main

import (
	"os"

	"github.com/ollykeran/sshush/internal/cli"
	"github.com/ollykeran/sshush/internal/harden"
	"github.com/ollykeran/sshush/internal/sshsig"
)

func main() {
	// It may handle passphrases: not fatal, as one easier to read beats none.
	_ = harden.Client()
	if sshsig.Wanted(os.Args[1:]) {
		os.Exit(sshsig.Main(os.Args[1:]))
	}
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
