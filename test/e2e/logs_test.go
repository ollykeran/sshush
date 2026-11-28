package e2e

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secfile"
)

// The daemon's log names the program behind each request, 'sshush logs' shows
// it, and 'sshush logs -f' gets new events from the running agent.
func TestE2E_AgentLog(t *testing.T) {
	binDir, configPath, dir := startAgentWithKey(t, "e2e-log-key")
	sign := func() {
		t.Helper()
		// The way selftest does: list, then sign with the first key.
		if _, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "selftest"); code != 0 {
			t.Logf("selftest: exit %d (it may object to the environment)\n%s", code, stderr)
		}
	}
	sign()
	stdout, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "logs", "--json")
	if code != 0 {
		t.Fatalf("logs: exit %d\n%s", code, stderr)
	}
	var found *agent.Event
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var e agent.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if e.Op == agent.EventSign {
			found = &e
		}
	}
	via := agent.ViaUnix
	if runtime.GOOS == "windows" {
		via = agent.ViaPipe
	}
	if found == nil || found.KeyComment != "e2e-log-key" || found.Via != via || found.App() != exeName("sshush") || found.Result != agent.ResultOK {
		t.Fatalf("sign event %+v in\n%s", found, stdout)
	}
	if private, err := secfile.IsPrivate(filepath.Join(dir, "agent.log")); err != nil || !private {
		t.Errorf("agent.log: private = %v, %v", private, err)
	}

	follow := sshushCommand(binDir, configPath, dir, "logs", "-f", "-n", "1", "--json")
	follow.Stderr = os.Stderr
	out, err := follow.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := follow.Start(); err != nil {
		t.Fatal(err)
	}
	defer stopProcess(follow)
	lines := make(chan string, 20)
	go func() {
		for s := bufio.NewScanner(out); s.Scan(); {
			lines <- s.Text()
		}
	}()
	next := func() agent.Event {
		t.Helper()
		select {
		case line := <-lines:
			var e agent.Event
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("line %q: %v", line, err)
			}
			return e
		case <-time.After(10 * time.Second):
			t.Fatal("logs -f printed nothing")
			return agent.Event{}
		}
	}
	first := next()
	sign()
	if e := next(); e.Op != agent.EventSign || e.Run != first.Run || e.Seq != first.Seq+1 {
		t.Errorf("followed %+v after %+v", e, first)
	}
}

func stopProcess(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}
