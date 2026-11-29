package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/wslsetup"
	"github.com/spf13/cobra"
)

// wslTimeout bounds what is asked of a distro, starting it included.
const wslTimeout = 2 * time.Minute

func newWSLCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "wsl",
		Short: "Have WSL distros use this agent",
		Long:  "Have ssh and git in WSL distros use the agent on Windows, with nothing to install in the distro by hand.",
		Args:  argsNoneOrHelp,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the distros, and how each reaches the agent",
		Long:  "List the WSL distros, and how each reaches the agent. Only distros that run are asked; --all starts the others to ask them.",
		Args:  argsNoneOrHelp,
		RunE:  runWSLList,
	}
	list.Flags().Bool("all", false, "ask distros that do not run as well, which starts them")
	list.Flags().Bool("json", false, "print the list as JSON")
	setup := &cobra.Command{
		Use:     "setup <distro>",
		Short:   "Have a distro use this agent",
		Example: "sshush wsl setup Ubuntu\nsshush wsl setup Ubuntu --systemd",
		Long: "Put sshush-wsl-relay into ~/.local/bin in the distro, and lines that start it into the startup file of your shell there, " +
			"which are shown first. A distro that has sshush is set up to relay to this one instead. Run it again to update the relay.",
		Args: cobra.ExactArgs(1),
		RunE: runWSLSetup,
	}
	setup.Flags().Bool("systemd", false, "also start the relay with the distro, as a systemd user unit")
	setup.Flags().BoolP("yes", "y", false, "do not ask")
	remove := &cobra.Command{
		Use:   "remove <distro>",
		Short: "Undo setup in a distro",
		Long:  "Take sshush-wsl-relay, and the lines that start it, out of the distro. An sshush that is installed there is left alone.",
		Args:  cobra.ExactArgs(1),
		RunE:  runWSLRemove,
	}
	remove.Flags().BoolP("yes", "y", false, "do not ask")
	cmd.AddCommand(list, setup, remove)
	return cmd
}

// wslSystem is the machine, if it is one that has WSL, and its distros.
func wslSystem(ctx context.Context, cmd *cobra.Command) (doctor.System, []string, error) {
	if goruntime.GOOS != "windows" {
		return nil, nil, style.NewOutput().Error("'sshush wsl' is for Windows; run it there").AsError()
	}
	configPath, _ := runtime.ResolveConfigPath(cmd) // may not exist
	sys := doctor.Local(configPath)
	names, err := wslsetup.List(ctx, sys)
	if err != nil {
		return nil, nil, style.NewOutput().Error(err.Error()).AsError()
	}
	return sys, names, nil
}

// wslDistro is the distro called name, as it is spelled.
func wslDistro(name string, names []string) (string, error) {
	i := slices.IndexFunc(names, func(n string) bool { return strings.EqualFold(n, name) })
	if i < 0 {
		return "", style.NewOutput().
			Error("there is no distro " + name).
			Info("there is: " + strings.Join(names, ", ")).
			AsError()
	}
	return names[i], nil
}

// wslRow is a distro in the list.
type wslRow struct {
	Name      string `json:"name"`
	Running   bool   `json:"running"`
	Ready     bool   `json:"ready"`
	State     string `json:"state"`
	Transport string `json:"transport,omitempty"`
	Version   string `json:"version,omitempty"`
}

func runWSLList(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), wslTimeout)
	defer cancel()
	sys, names, err := wslSystem(ctx, cmd)
	if err != nil {
		return err
	}
	all, _ := cmd.Flags().GetBool("all")
	asJSON, _ := cmd.Flags().GetBool("json")
	running := doctor.Running(ctx, sys)
	ask := names
	if !all {
		ask = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !slices.Contains(running, n) })
	}
	asked := map[string]doctor.Distro{}
	for _, d := range doctor.Distros(ctx, sys, ask) {
		asked[d.Name] = d
	}
	rows := []wslRow{}
	for _, n := range names {
		r := wslRow{Name: n, Running: slices.Contains(running, n), State: "is not running; --all starts it to ask"}
		if d, ok := asked[n]; ok {
			r.Ready, r.State, r.Transport, r.Version = d.Ready(), d.State(), d.Transport, d.InstalledVersion()
		}
		rows = append(rows, r)
	}
	out := cmd.OutOrStdout()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	printed := style.NewOutput()
	for _, r := range rows {
		mark := style.Dim("- ")
		if r.Ready {
			mark = style.Success("✓ ")
		}
		printed.Add(mark + style.Text(r.Name+": "+r.State))
	}
	if len(rows) == 0 {
		printed.Info("WSL has no distros")
	}
	printed.PrintTo(out)
	return nil
}

// confirmWSL asks whether to go on.
func confirmWSL(in *bufio.Reader, w io.Writer, question string) bool {
	fmt.Fprint(w, question+" [y/N] ")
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

func wslError(err error) error { return style.NewOutput().Error(err.Error()).AsError() }

func runWSLSetup(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), wslTimeout)
	defer cancel()
	sys, names, err := wslSystem(ctx, cmd)
	if err != nil {
		return err
	}
	name, err := wslDistro(args[0], names)
	if err != nil {
		return err
	}
	yes, _ := cmd.Flags().GetBool("yes")
	systemd, _ := cmd.Flags().GetBool("systemd")
	in, out := bufio.NewReader(cmd.InOrStdin()), cmd.ErrOrStderr()
	d := doctor.Distros(ctx, sys, []string{name})[0]
	if !d.CanSetUp() && (d.Version != "" || d.Err != nil) {
		return wslError(fmt.Errorf("%s: %s", name, d.State()))
	}
	if d.Version != "" {
		if systemd {
			return wslError(fmt.Errorf("%s has sshush, which --systemd is not for", name))
		}
		if !yes && !confirmWSL(in, out, name+" has sshush "+d.Version+". Write a config there if it has none, and start its relay?") {
			return nil
		}
		// The time the user took does not count.
		ctx, cancel := context.WithTimeout(cmd.Context(), wslTimeout)
		defer cancel()
		if err := doctor.SetUpDistro(ctx, sys, name); err != nil {
			return wslError(err)
		}
	} else {
		c, err := wslsetup.Plan(ctx, sys, name, wslsetup.Options{Systemd: systemd})
		if err != nil {
			return wslError(err)
		}
		fmt.Fprintf(out, "In %s, sshush-wsl-relay goes to %s/.local/bin.\n", name, c.Home)
		if c.Unit != "" {
			fmt.Fprintf(out, "A systemd user unit starts it:\n\n%s\n", c.Unit)
		}
		if diff := c.Diff(); diff != "" {
			fmt.Fprintf(out, "Your shell's startup file changes:\n\n%s\n", diff)
		}
		if !yes && !confirmWSL(in, out, "Go on?") {
			return nil
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), wslTimeout)
		defer cancel()
		if err := c.Apply(ctx, sys); err != nil {
			return wslError(err)
		}
	}
	ctx, cancel = context.WithTimeout(cmd.Context(), wslTimeout)
	defer cancel()
	d = doctor.Distros(ctx, sys, []string{name})[0]
	if !d.Ready() {
		return wslError(fmt.Errorf("%s: %s", name, d.State()))
	}
	style.NewOutput().Success("✓ " + name + " " + d.State()).Info("open a new shell in it").PrintTo(out)
	return nil
}

func runWSLRemove(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), wslTimeout)
	defer cancel()
	sys, names, err := wslSystem(ctx, cmd)
	if err != nil {
		return err
	}
	name, err := wslDistro(args[0], names)
	if err != nil {
		return err
	}
	if d := doctor.Distros(ctx, sys, []string{name})[0]; d.Err == nil && d.Relay == "" {
		return wslError(fmt.Errorf("%s: %w", name, wslsetup.ErrNoRelay))
	}
	c, err := wslsetup.PlanRemoval(ctx, sys, name)
	if err != nil {
		return wslError(err)
	}
	out := cmd.ErrOrStderr()
	fmt.Fprintf(out, "In %s, %s/.local/bin/sshush-wsl-relay is stopped and removed.\n", name, c.Home)
	if diff := c.Diff(); diff != "" {
		fmt.Fprintf(out, "Your shell's startup file changes:\n\n%s\n", diff)
	}
	if yes, _ := cmd.Flags().GetBool("yes"); !yes && !confirmWSL(bufio.NewReader(cmd.InOrStdin()), out, "Go on?") {
		return nil
	}
	ctx, cancel = context.WithTimeout(cmd.Context(), wslTimeout)
	defer cancel()
	if err := c.Remove(ctx, sys); err != nil {
		return wslError(err)
	}
	style.NewOutput().Success("✓ " + name + " no longer uses this agent").PrintTo(out)
	return nil
}

// warnSkew notes on out that the sshush on Windows is another version than
// this one, and what to do about it.
func warnSkew(out *style.Output, here, windows string) {
	for i, line := range bridge.SkewAdvice(here, windows, "install "+windows+" from "+bridge.ReleasesURL+", or the package you installed it with") {
		if i == 0 {
			out.Warn(line)
		} else {
			out.Info(line)
		}
	}
}
