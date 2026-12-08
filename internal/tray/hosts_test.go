package tray

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

func hostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	raw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestHostsMatching(t *testing.T) {
	key := hostKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	entries := knownhosts.Parse([]byte("a.example " + line + "\n" + xknownhosts.HashHostname("secret.example") + " " + line + "\n@revoked b.example " + line + "\n"))
	for text, want := range map[string]int{"": 3, "A.EX": 1, "secret.example": 1, "secret": 0, "revoked": 1, ssh.FingerprintSHA256(key): 3, "none": 0} {
		if got := hostsMatching(entries, text); len(got) != want {
			t.Errorf("%q: %d, want %d", text, len(got), want)
		}
	}
	if q := hostsQuestion(entries[1]); !strings.Contains(q, "line 2") || strings.Contains(q, "|1|") {
		t.Error(q)
	}
	if q := hostsQuestion(entries[0]); !strings.Contains(q, "a.example") || strings.Contains(q, "REVOKED") {
		t.Error(q)
	}
	if q := hostsQuestion(entries[2]); !strings.Contains(q, "REVOKED") {
		t.Error(q)
	}
}

func TestCanGive(t *testing.T) {
	up := MainState{Reachable: true, Backend: agent.Backend{Mode: "keys", SpeaksOps: true}}
	key := vaultops.IdentityView{Fingerprint: "SHA256:x", Loaded: vaultops.LoadYes, PublicKey: hostKey(t).Marshal()}
	unloaded, broken := key, key
	unloaded.Loaded, broken.PublicKey = vaultops.LoadNo, []byte("x")
	locked := MainState{Reachable: true, Backend: agent.Backend{Mode: "vault", VaultLocked: true}}
	for name, tc := range map[string]struct {
		s    MainState
		sel  *vaultops.IdentityView
		want bool
	}{
		"loaded": {up, &key, true}, "none": {up, nil, false}, "not loaded": {up, &unloaded, false}, "broken": {up, &broken, false},
		"locked": {locked, &key, false}, "stopped": {MainState{}, &key, false},
	} {
		if got := canGive(tc.s, tc.sel); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestParseHosts(t *testing.T) {
	got, err := parseHosts(" github.com, *.corp;a\tb ")
	if err != nil || !slices.Equal(got, []string{"github.com", "*.corp", "a", "b"}) {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := parseHosts("a \"b\""); err == nil {
		t.Errorf("took %q", got)
	}
}

func TestFormHost(t *testing.T) {
	key := hostKey(t)
	h, err := formHost(" web ", "10.0.0.1", "", " 2222 ", "", key, "")
	if err != nil || h.Alias != "web" || h.Port != 2222 || h.Public == nil {
		t.Errorf("%+v, %v", h, err)
	}
	for _, bad := range [][5]string{{"", "h"}, {"a", ""}, {"a", "h", "", "x"}, {"a", "h", "", "0"}, {"a", "h", "", "70000"}, {"a", "h", "u v"}} {
		if h, err := formHost(bad[0], bad[1], bad[2], bad[3], bad[4], key, ""); err == nil {
			t.Errorf("took %+v", h)
		}
	}
}

func TestDetailSaysWhereAKeyIsOffered(t *testing.T) {
	key := vaultops.IdentityView{Fingerprint: "SHA256:x", Loaded: vaultops.LoadYes}
	s := MainState{Reachable: true, Hosts: map[string]agent.KeyHosts{"SHA256:x": {Hosts: []string{"a", "b"}, FromConfig: true}}}
	if d := detailOf(s, &key); !slices.Contains(d.Certificate, "Offered to: a, b (config)") {
		t.Errorf("%q", d.Certificate)
	}
	s.Hosts = nil
	if d := detailOf(s, &key); len(d.Certificate) != 1 {
		t.Errorf("%q", d.Certificate)
	}
}

func TestRequestLabel_signedMessage(t *testing.T) {
	if got := requestLabel(agent.Event{Op: agent.EventSign, Detail: "sshsig:git"}); got != "Sign for git" {
		t.Error(got)
	}
}

// No two controls of the main window have the same ID.
func TestHostsIDsAreTheirOwn(t *testing.T) {
	for id := range hostsPage {
		if vaultPage[id] || settingsPage[id] || activityPage[id] || connectionsPage[id] {
			t.Errorf("%d is another page's too", id)
		}
	}
	for id := range connectionsPage {
		if vaultPage[id] || settingsPage[id] || activityPage[id] {
			t.Errorf("%d is another page's too", id)
		}
	}
}

func TestHostsRemoveQuestion(t *testing.T) {
	key := hostKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	entries := knownhosts.Parse([]byte("a.example " + line + "\n" + xknownhosts.HashHostname("secret.example") + " " + line +
		"\n@revoked b.example " + line + "\n@revoked c.example " + line + "\n"))
	if q := hostsRemoveQuestion(entries[:1]); q != hostsQuestion(entries[0]) {
		t.Error(q)
	}
	q := hostsRemoveQuestion(entries)
	for _, want := range []string{"Remove these 4 entries", "a.example", "line 2, hashed", "b.example  @revoked", "2 of them mark keys as REVOKED", "known_hosts.old"} {
		if !strings.Contains(q, want) {
			t.Errorf("no %q in %q", want, q)
		}
	}
	if strings.Contains(q, "|1|") {
		t.Error(q)
	}
	if q := hostsRemoveQuestion(entries[1:3]); !strings.Contains(q, "One of them marks") {
		t.Error(q)
	}
	for _, tc := range []struct {
		asked, gone int
		want        string
	}{
		{1, 1, "Removed a.example from known_hosts."}, {1, 0, "It was no longer in known_hosts."},
		{4, 4, "Removed 4 entries from known_hosts."}, {4, 3, "Removed 3 entries from known_hosts; 1 was no longer there."},
		{4, 2, "Removed 2 entries from known_hosts; 2 were no longer there."},
		{2, 0, "They were no longer in known_hosts."},
	} {
		if got := hostsRemoved(entries[:tc.asked], tc.gone); got != tc.want {
			t.Errorf("%d of %d: %q", tc.gone, tc.asked, got)
		}
	}
}
