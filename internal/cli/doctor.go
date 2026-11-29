package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
)

// fixAll is what --fix means without a check's ID.
const fixAll = "all"

// fixTimeout bounds one fix, the user's answer to Windows' administrator
// prompt included.
const fixTimeout = 5 * time.Minute

func newDoctorCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Find what keeps ssh from using sshush, and fix it",
		Example: "sshush doctor\nsshush doctor --fix\nsshush doctor --fix=git.ssh\n" +
			"sshush doctor --fix --yes\nsshush doctor --json",
		Long: "Look for what gets in the way of sshush: another agent, an ssh that cannot reach it, " +
			"settings that point somewhere else. Each check says what it found and what can be done about it.\n\n" +
			"Nothing is changed without --fix, which asks before each fix. With --yes it does not ask, " +
			"but leaves out the fixes that need an administrator. Nothing found is sent anywhere; " +
			"the checksum check downloads the published checksums, as selftest does.\n\n" +
			"Exits with status 1 when a check fails.",
		Args: argsNoneOrHelp,
		RunE: runDoctor,
	}
	cmd.Flags().String("fix", "", "offer to fix what was found, or only the check with this ID")
	cmd.Flags().Lookup("fix").NoOptDefVal = fixAll
	cmd.Flags().Bool("json", false, "print the report as JSON")
	cmd.Flags().BoolP("yes", "y", false, "apply fixes without asking, except those that need an administrator")
	cmd.Flags().Bool("elevated", false, "apply the administrator's fix of the check --fix names, which has been agreed to")
	_ = cmd.Flags().MarkHidden("elevated")
	cmd.MarkFlagsMutuallyExclusive("json", "fix")
	cmd.MarkFlagsMutuallyExclusive("json", "yes")
	return cmd
}

// isDoctorCmd reports whether cmd is doctor, which must not change anything by
// being run: no first-run setup, and it makes do without a config file.
func isDoctorCmd(cmd *cobra.Command) bool {
	return cmd != nil && cmd.Name() == "doctor" && cmd.Parent() == cmd.Root()
}

// doctorDefaultConfig is the config doctor checks against when there is no
// file: what the file made on the first run says.
func doctorDefaultConfig() config.Config {
	return config.Config{AgentType: config.AgentTypeKeys, SocketPath: platform.DefaultSocketPath(),
		PageantEmulation: true, CygwinSocket: platform.DefaultCygwinSocketPath()}
}

func runDoctor(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return fmt.Errorf("cli: get socket path: %w", err)
	}
	configPath, _ := runtime.ResolveConfigPath(cmd) // may not exist
	o := doctor.Options{
		System:        doctor.Local(configPath),
		Config:        *cfg,
		SocketPath:    socketPath,
		ProcessEnv:    true,
		UnlockPending: unlockPendingFix(socketPath),
	}
	fix, _ := cmd.Flags().GetString("fix")
	yes, _ := cmd.Flags().GetBool("yes")
	asJSON, _ := cmd.Flags().GetBool("json")
	elevated, _ := cmd.Flags().GetBool("elevated")
	if elevated {
		return applyElevated(cmd.Context(), o, fix)
	}
	if fix == "" && yes {
		fix = fixAll
	}

	var report doctor.Report
	if fix != "" && fix != fixAll {
		f, err := doctor.RunOne(cmd.Context(), o, fix)
		if err != nil {
			return style.NewOutput().Error(err.Error()).Info("'sshush doctor' lists the checks by ID").AsError()
		}
		report = doctor.Report{f}
	} else {
		report = doctor.Run(cmd.Context(), o)
	}
	out := cmd.OutOrStdout()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report.JSON()); err != nil {
			return err
		}
		return doctorExit(report)
	}
	printReport(out, report, fix == "")
	if fix != "" {
		report = applyFixes(cmd.Context(), o, report, yes, bufio.NewReader(cmd.InOrStdin()), out)
	}
	return doctorExit(report)
}

// doctorExit is the error that makes a failed check the command's exit status.
func doctorExit(r doctor.Report) error {
	n := r.Count(doctor.Fail)
	switch n {
	case 0:
		return nil
	case 1:
		return style.NewOutput().Error("1 check failed").AsError()
	}
	return style.NewOutput().Error(fmt.Sprintf("%d checks failed", n)).AsError()
}

// applyElevated applies the fix of the check id in the process an earlier
// doctor started as administrator, after it asked.
func applyElevated(ctx context.Context, o doctor.Options, id string) error {
	f, err := doctor.RunOne(ctx, o, id)
	if err != nil {
		return err
	}
	if f.Fix == nil || !f.Fix.NeedsAdmin || f.Fix.Apply == nil {
		return style.NewOutput().Error(id + " has nothing for an administrator to fix").AsError()
	}
	if !o.System.IsElevated() {
		return style.NewOutput().Error("--elevated is for a process that runs as administrator").AsError()
	}
	return f.Fix.Apply(ctx)
}

var doctorMarks = map[doctor.Status]string{doctor.OK: "✓", doctor.Warn: "!", doctor.Fail: "✗", doctor.Skip: "-"}

func printReport(w io.Writer, r doctor.Report, hint bool) {
	out := style.NewOutput()
	skipped, fixes := 0, 0
	for _, f := range r {
		if f.Status == doctor.Skip && len(r) > 1 {
			skipped++
			continue
		}
		paint := style.Success
		switch f.Status {
		case doctor.Warn:
			paint = style.Warn
		case doctor.Fail:
			paint = style.Err
		case doctor.Skip:
			paint = style.Dim
		}
		out.Add(paint(doctorMarks[f.Status]+" "+f.Title) + style.Dim("  "+f.ID))
		if f.Status != doctor.OK {
			out.Info("  " + f.Detail)
		}
		if f.Fix != nil {
			fixes++
			out.Add(style.Focus("  fix: ") + style.Text(describeFix(f.Fix)))
		}
	}
	out.Spacer()
	out.Info(fmt.Sprintf("%d failed, %d to look at, %d fine, %d that do not apply",
		r.Count(doctor.Fail), r.Count(doctor.Warn), r.Count(doctor.OK), max(skipped, r.Count(doctor.Skip))))
	if hint && fixes > 0 {
		out.Info("'sshush doctor --fix' goes through the fixes, asking before each")
	}
	out.PrintTo(w)
}

func describeFix(f *doctor.Fix) string {
	if f.NeedsAdmin {
		return f.Describe + " (as administrator)"
	}
	return f.Describe
}

// applyFixes goes through the fixes in r, asking on in unless yes, and returns
// r with the checks whose fix was applied run again.
func applyFixes(ctx context.Context, o doctor.Options, r doctor.Report, yes bool, in *bufio.Reader, w io.Writer) doctor.Report {
	out := append(doctor.Report(nil), r...)
	offered := 0
	for i, f := range out {
		if f.Fix == nil {
			continue
		}
		// An earlier fix may have put this right as well.
		if offered > 0 {
			if again, err := doctor.RunOne(ctx, o, f.ID); err == nil {
				f, out[i] = again, again
			}
			if f.Fix == nil {
				continue
			}
		}
		offered++
		if yes && f.Fix.NeedsAdmin {
			style.NewOutput().Warn(f.Title + ": left alone, as the fix needs an administrator").
				Info("run 'sshush doctor --fix=" + f.ID + "'").PrintTo(w)
			continue
		}
		if !yes && !confirmFix(in, w, f) {
			continue
		}
		fixCtx, cancel := context.WithTimeout(ctx, fixTimeout)
		err := doctor.Apply(fixCtx, o.System, f)
		cancel()
		switch {
		case errors.Is(err, doctor.ErrInWindow):
			style.NewOutput().Info(f.Title + ": " + err.Error()).PrintTo(w)
			continue
		case err != nil:
			style.NewOutput().Error(f.Title + ": " + err.Error()).PrintTo(w)
			continue
		}
		again, err := doctor.RunOne(ctx, o, f.ID)
		if err != nil {
			continue
		}
		out[i] = again
		if again.Status == doctor.OK || again.Status == doctor.Skip {
			style.NewOutput().Success("✓ " + f.Title + ": fixed").PrintTo(w)
		} else {
			style.NewOutput().Warn(f.Title + ": applied, and now: " + again.Detail).PrintTo(w)
		}
	}
	if offered == 0 {
		style.NewOutput().Info("nothing to fix from here").PrintTo(w)
	}
	// What the last fixes did to the checks before them.
	for i, f := range out {
		if offered > 0 && f.Status == doctor.Fail {
			if again, err := doctor.RunOne(ctx, o, f.ID); err == nil {
				out[i] = again
			}
		}
	}
	return out
}

func confirmFix(in *bufio.Reader, w io.Writer, f doctor.Finding) bool {
	fmt.Fprintf(w, "%s: %s? [y/N] ", f.Title, describeFix(f.Fix))
	line, _ := in.ReadString('\n')
	if line == "" {
		fmt.Fprintln(w) // end of input
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// unlockPendingFix loads key files that need a passphrase, asking for each.
func unlockPendingFix(socketPath string) func(context.Context, []agent.PendingKey) error {
	return func(_ context.Context, pending []agent.PendingKey) error {
		if !isTTY(os.Stdin) {
			return errors.New("there is no terminal to ask for the passphrase on")
		}
		session, err := agent.Open(socketPath)
		if err != nil {
			return err
		}
		defer session.Close()
		out := style.NewOutput()
		if failed := unlockPendingKeys(session, pending, out); failed > 0 {
			out.PrintErr()
			return fmt.Errorf("%d not unlocked", failed)
		}
		return nil
	}
}
