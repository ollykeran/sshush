package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
)

func newAuditCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Look for keys that are weak, old, unused or unprotected",
		Long: "Look at the agent's keys, and at the private key files sshush knows of, for what should be replaced, protected or removed. " +
			"Nothing is changed. What the agent was asked to do is in 'sshush logs'.\n\n" +
			"Exits with status 1 when something is bad, and not for what is only worth a look.",
		Example: "sshush audit\nsshush audit --stale-days 90 --max-age 2\nsshush audit --json",
		Args:    argsNoneOrHelp,
		RunE:    runAudit,
	}
	cmd.Flags().Int("stale-days", int(hygiene.DefaultLimits.Stale/hygiene.Day), "mention keys not used for so many days; 0 for none")
	cmd.Flags().Int("max-age", int(hygiene.DefaultLimits.MaxAge/hygiene.Year), "mention keys older than so many years; 0 for none")
	cmd.Flags().Bool("json", false, "print the findings as JSON")
	return cmd
}

func runAudit(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	env, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	days, _ := cmd.Flags().GetInt("stale-days")
	years, _ := cmd.Flags().GetInt("max-age")
	if days < 0 || days > 36500 || years < 0 || years > 100 {
		return plainError(fmt.Errorf("--stale-days and --max-age are 0 or more, up to a hundred years"))
	}
	found, err := hygiene.Run(env, *cfg, hygiene.Limits{Stale: time.Duration(days) * hygiene.Day, MaxAge: time.Duration(years) * hygiene.Year})
	if err != nil {
		return vaultError(err)
	}
	if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
		if found == nil {
			found = []hygiene.Finding{}
		}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(found); err != nil {
			return err
		}
		return auditExit(found)
	}
	out := style.NewOutput()
	for _, f := range found {
		line := audit.Clean(f.Subject) + ": " + audit.Clean(f.Detail)
		switch f.Severity {
		case hygiene.Bad:
			out.Error(line)
		case hygiene.Warn:
			out.Warn(line)
		default:
			out.Info(line)
		}
		if f.Fix != "" {
			out.Add("    " + audit.Clean(f.Fix))
		}
	}
	if len(found) == 0 {
		out.Success("nothing to look at")
	}
	out.PrintTo(cmd.OutOrStdout())
	return auditExit(found)
}

// auditExit is the error that makes what is bad the command's exit status.
func auditExit(found []hygiene.Finding) error {
	switch n := hygiene.Count(found, hygiene.Bad); n {
	case 0:
		return nil
	case 1:
		return style.NewOutput().Error("1 thing is bad").AsError()
	default:
		return style.NewOutput().Error(fmt.Sprintf("%d things are bad", n)).AsError()
	}
}
