package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ollykeran/sshush/internal/clipboard"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
)

// forgeTimeout bounds what the site's program does.
const forgeTimeout = time.Minute

// What adding a key to a site uses; tests replace them.
var (
	forgeRun  forge.Runner = forge.Local
	openURL                = platform.OpenURL
	copyPlain              = clipboard.Copy
)

func newForgeCommand(site forge.Site, name string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   name,
		Short: "Add a key to your " + site.Name + " account",
	}
	add := &cobra.Command{
		Use:   "add-key [key]",
		Short: "Add a key to your " + site.Name + " account",
		Long: "Add a key of the agent's, by its fingerprint or comment, to your " + site.Name + " account. " +
			"It is added with " + site.Program + " when that is installed and signed in; otherwise the key is copied " +
			"and the page to paste it into is opened. sshush never sees your token.",
		Example: "sshush " + name + " add-key work\nsshush " + name + " add-key work --signing",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, _, list, err := agentKeys(cmd)
			if err != nil {
				return err
			}
			defer s.Close()
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			key, err := pickKey(list, name)
			if err != nil {
				return err
			}
			signing, _ := cmd.Flags().GetBool("signing")
			return addToForge(cmd.Context(), site, key, signing)
		},
	}
	add.Flags().Bool("signing", false, "add it to verify signed commits with, rather than to sign in with")
	cmd.AddCommand(add)
	return cmd
}

// addToForge adds key with the site's program or, where that cannot, has the
// user add it.
func addToForge(ctx context.Context, site forge.Site, key hostrules.Key, signing bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, forgeTimeout)
	defer cancel()
	err := site.Add(ctx, forgeRun, key.Public, key.Comment, signing)
	if err == nil {
		style.NewOutput().Success("added the key to " + site.Name).Info("title: " + forge.Title(key.Comment)).PrintErr()
		return nil
	}
	if !errors.Is(err, forge.ErrByHand) {
		return plainError(err)
	}
	out := style.NewOutput().Info(fmt.Sprintf("%s is not installed, or not signed in.", site.Program))
	if err := copyPlain(forge.Line(key.Public, key.Comment)); err != nil {
		out.Info("Copy this key: " + forge.Line(key.Public, key.Comment))
	} else {
		out.Success("copied the public key")
	}
	if signing {
		out.Info("On the page, choose the key type for signing.")
	}
	if err := openURL(site.URL); err != nil {
		out.Info("Paste it at " + site.URL)
	} else {
		out.Info("Paste it into the page that opened: " + site.URL)
	}
	out.PrintErr()
	return nil
}
