package tray

import (
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	ssh "golang.org/x/crypto/ssh"
)

// memoryKeys is an agent of key files that holds three keys: one from a file,
// one in a device, and one only in memory.
func memoryKeys(t *testing.T) MainState {
	t.Helper()
	s := MainState{Managed: true, Reachable: true, Backend: agent.Backend{Mode: "keys"}, KeyFiles: map[string]string{}, Meta: map[string]agent.KeyMeta{}}
	var fps []string
	for _, name := range []string{"file", "device", "memory"} {
		key := testKey(t, name)
		pub, err := ssh.ParsePublicKey(key.Blob)
		if err != nil {
			t.Fatal(err)
		}
		s.Keys = append(s.Keys, key)
		fps = append(fps, agent.KeyFingerprint(pub))
	}
	s.KeyFiles[fps[0]] = "id_ed25519"
	s.Meta[fps[1]] = agent.KeyMeta{Hardware: &hw.Info{}}
	return s
}

func TestKeysLost(t *testing.T) {
	s := memoryKeys(t)
	if n := keysLost(s); n != 1 {
		t.Errorf("%d keys, want the one in memory", n)
	}
	s.Backend.Mode = "vault"
	if n := keysLost(s); n != 0 {
		t.Errorf("a vault loses %d", n)
	}
	if n := keysLost(MainState{}); n != 0 {
		t.Errorf("no agent loses %d", n)
	}
	for want, got := range map[string]string{
		"Stop the agent?\n\n1 key it holds is not":      stopQuestion(1, false),
		"Restart the agent?\n\n2 keys it holds are not": stopQuestion(2, true),
	} {
		if !strings.HasPrefix(got, want) {
			t.Errorf("asks %q, want %q", got, want)
		}
	}
}
