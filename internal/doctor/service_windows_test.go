package doctor

import (
	"os"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestServiceFix stops and disables the real ssh-agent service, so it runs
// only where that is asked for: on a CI runner, as administrator.
func TestServiceFix(t *testing.T) {
	if os.Getenv("SSHUSH_TEST_SSH_AGENT_SERVICE") == "" {
		t.Skip("set SSHUSH_TEST_SSH_AGENT_SERVICE=1 to change this machine's ssh-agent service")
	}
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	// Not deferred: the cleanup below, which runs first, needs them.
	t.Cleanup(func() { _ = m.Disconnect() })
	s, err := m.OpenService(sshAgentService)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	before, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Query()
	if err != nil {
		t.Fatal(err)
	}
	setStart := func(start uint32) {
		c := before
		c.StartType = start
		if err := s.UpdateConfig(c); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		setStart(before.StartType)
		if state.State == svc.Running {
			_ = s.Start()
		}
	})
	setStart(mgr.StartAutomatic)
	if state.State != svc.Running {
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
	}

	sys := Local("")
	o := Options{System: sys, SocketPath: pipe, Config: config.Config{AgentType: config.AgentTypeKeys, SocketPath: pipe}}
	f, err := RunOne(t.Context(), o, "win.sshagent-service")
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != Fail || f.Fix == nil || !f.Fix.NeedsAdmin {
		t.Fatalf("with the service running: %+v", f)
	}
	if err := Apply(t.Context(), sys, f); err != nil {
		t.Fatal(err)
	}
	if f, _ = RunOne(t.Context(), o, "win.sshagent-service"); f.Status != OK {
		t.Errorf("after the fix: %+v", f)
	}
}
