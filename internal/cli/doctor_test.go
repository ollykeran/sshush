package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
)

// doctorSystem is this machine, but for what would change it.
type doctorSystem struct {
	doctor.System
	elevated []string
}

func (s *doctorSystem) RunElevated(_ context.Context, args ...string) error {
	s.elevated = append(s.elevated, strings.Join(args, " "))
	return nil
}
func (s *doctorSystem) IsElevated() bool { return false }

func TestApplyFixes(t *testing.T) {
	report := func(applied *int) doctor.Report {
		return doctor.Report{
			{ID: "keys.pending", Title: "One", Result: doctor.Result{Status: doctor.Warn,
				Fix: &doctor.Fix{Describe: "do it", Apply: func(context.Context) error { *applied++; return nil }}}},
			{ID: "none", Title: "Two", Result: doctor.Result{Status: doctor.Fail, Detail: "no fix"}},
		}
	}
	for _, tc := range []struct {
		name, input string
		yes         bool
		want        int
	}{
		{"yes", "y\n", false, 1},
		{"no", "n\n", false, 0},
		{"enter", "\n", false, 0},
		{"no input", "", false, 0},
		{"--yes", "", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			applied := 0
			sys := &doctorSystem{System: doctor.Local("")}
			o := doctor.Options{System: sys, SocketPath: filepath.Join(t.TempDir(), "none.sock")}
			var out bytes.Buffer
			applyFixes(t.Context(), o, report(&applied), tc.yes, bufio.NewReader(strings.NewReader(tc.input)), &out)
			if applied != tc.want {
				t.Errorf("applied %d times, want %d\n%s", applied, tc.want, out.String())
			}
		})
	}
}

// --yes never does what takes an administrator, and a yes to it goes to an
// elevated sshush rather than being tried here.
func TestApplyFixes_admin(t *testing.T) {
	r := doctor.Report{{ID: "win.sshagent-service", Title: "Service", Result: doctor.Result{Status: doctor.Fail,
		Fix: &doctor.Fix{Describe: "stop it", NeedsAdmin: true, Apply: func(context.Context) error {
			t.Error("applied without being administrator")
			return nil
		}}}}}
	sys := &doctorSystem{System: doctor.Local("")}
	o := doctor.Options{System: sys, SocketPath: filepath.Join(t.TempDir(), "none.sock")}
	var out bytes.Buffer
	applyFixes(t.Context(), o, r, true, bufio.NewReader(strings.NewReader("y\n")), &out)
	if len(sys.elevated) != 0 {
		t.Errorf("--yes ran %v as administrator", sys.elevated)
	}
	applyFixes(t.Context(), o, r, false, bufio.NewReader(strings.NewReader("y\n")), &out)
	if len(sys.elevated) != 1 || !strings.Contains(sys.elevated[0], "--fix=win.sshagent-service") {
		t.Errorf("ran %v as administrator", sys.elevated)
	}
}

func TestApplyElevated_refuses(t *testing.T) {
	o := doctor.Options{System: &doctorSystem{System: doctor.Local("")}, SocketPath: filepath.Join(t.TempDir(), "none.sock"),
		Config: config.Config{AgentType: config.AgentTypeKeys}}
	// A fix that needs no administrator is not for the elevated process.
	if err := applyElevated(t.Context(), o, "agent.running"); err == nil {
		t.Error("applied an ordinary fix as administrator")
	}
	if err := applyElevated(t.Context(), o, "nonsense"); err == nil {
		t.Error("took a check that does not exist")
	}
}

// Running doctor makes no config and touches no startup file, and says in JSON
// that the agent is down.
func TestDoctorCommand_changesNothing(t *testing.T) {
	home := t.TempDir()
	for _, v := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "APPDATA"} {
		t.Setenv(v, home)
	}
	t.Setenv("SSHUSH_CONFIG", "")
	t.Chdir(home)
	root := NewRootCommand()
	root.SilenceErrors = true
	registerCommands(root)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"doctor", "--json", "--socket", filepath.Join(home, "none.sock")})
	if err := root.Execute(); err == nil {
		t.Error("exits 0 with the agent down")
	}
	var report struct {
		Results []struct{ ID, Status string }
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("%v in:\n%s", err, out.String())
	}
	found := false
	for _, r := range report.Results {
		found = found || (r.ID == "agent.running" && r.Status == "fail")
	}
	if !found {
		t.Errorf("the agent is down, but: %s", out.String())
	}
	var made []string
	_ = filepath.WalkDir(home, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			made = append(made, p)
		}
		return nil
	})
	if len(made) > 0 {
		t.Errorf("doctor made %v", made)
	}
}
