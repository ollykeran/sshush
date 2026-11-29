package e2e

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// A key added with -c is refused while nothing can ask about it, and with
// 'sshush approve --watch' running goes as its answers say.
func TestE2E_Approval(t *testing.T) {
	binDir, configPath, dir := startAgentWithKey(t, "e2e-key")
	keyPath := writeE2ETestKey(t, dir, "id_confirm", "e2e-confirm")
	if _, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "add", "-C", keyPath); code != 0 {
		t.Fatalf("add -C: exit %d\n%s", code, stderr)
	}
	if out, _, _ := runSSHush(t, binDir, configPath, dir, nil, "policy", "e2e-confirm"); !strings.Contains(out, "confirm=always") {
		t.Errorf("policy: %q", out)
	}
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := agent.Open(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	keys, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var confirm, plain *sshagent.Key
	for _, k := range keys {
		switch k.Comment {
		case "e2e-confirm":
			confirm = k
		case "e2e-key":
			plain = k
		}
	}
	if confirm == nil || plain == nil {
		t.Fatalf("keys: %v", keys)
	}
	if _, err := s.Sign(plain, []byte("x")); err != nil {
		t.Errorf("a key that does not say to ask: %v", err)
	}
	if _, err := s.Sign(confirm, []byte("x")); err == nil {
		t.Error("signed with nothing to ask")
	}

	// This program is not sshush, so it may not answer for the user.
	if _, err := s.Grants(); err == nil {
		t.Error("another program was shown the grants")
	}

	watch := sshushCommand(binDir, configPath, dir, "approve", "--watch")
	watch.Stderr = os.Stderr
	in, err := watch.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := watch.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := watch.Start(); err != nil {
		t.Fatal(err)
	}
	defer stopProcess(watch)
	text := make(chan string, 100)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := out.Read(buf)
			text <- string(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	until := func(want string) string {
		t.Helper()
		seen := ""
		for deadline := time.After(10 * time.Second); !strings.Contains(seen, want); {
			select {
			case part := <-text:
				seen += part
			case <-deadline:
				t.Fatalf("no %q in %q", want, seen)
			}
		}
		return seen
	}
	until("Ctrl+C")
	time.Sleep(time.Second) // until it waits on the agent
	for _, tc := range []struct {
		answer string
		ok     bool
	}{{"o\n", true}, {"\n", false}, {"l\n", true}, {"d\n", false}} {
		done := make(chan error, 1)
		go func() {
			_, err := s.Sign(confirm, []byte("x"))
			done <- err
		}()
		if seen := until("(default deny): "); !strings.Contains(seen, "e2e-confirm") || strings.Contains(seen, "15 minutes") {
			t.Errorf("asked: %q", seen)
		}
		if _, err := io.WriteString(in, tc.answer); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if (err == nil) != tc.ok {
				t.Errorf("answer %q: sign: %v", tc.answer, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the sign did not return")
		}
	}
}
