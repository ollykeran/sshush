package tray

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func certifiedKey(t *testing.T, validFor time.Duration) (key, cert *sshagent.Key) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p, _ := ssh.NewPublicKey(pub)
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	c := &ssh.Certificate{Key: p, CertType: ssh.UserCert, KeyId: "alice@corp", ValidPrincipals: []string{"alice"},
		ValidBefore: uint64(time.Now().Add(validFor).Unix())}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return &sshagent.Key{Format: p.Type(), Blob: p.Marshal(), Comment: "work"},
		&sshagent.Key{Format: c.Type(), Blob: c.Marshal(), Comment: "work"}
}

func TestRows_certificateIsItsKeys(t *testing.T) {
	key, cert := certifiedKey(t, 3*time.Hour)
	for name, keys := range map[string][]*sshagent.Key{"both": {key, cert}, "certificate alone": {cert}} {
		s := MainState{Reachable: true, Backend: agent.Backend{Mode: "keys", SpeaksOps: true}, Keys: keys}
		rows := s.Rows()
		if len(rows) != 1 || len(rows[0].Certificates) != 1 || rows[0].Fingerprint != agent.KeyFingerprint(key) {
			t.Fatalf("%s: rows %+v", name, rows)
		}
		s.Constraints = map[string][]string{rows[0].Fingerprint: {"github.com"}}
		got := strings.Join(detailOf(s, &rows[0]).Certificate, "\n")
		for _, want := range []string{"alice@corp", "Principals: alice", "expires in 2h", "github.com"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q is not in:\n%s", name, want, got)
			}
		}
		if !mainActions(s, &rows[0]).AttachCert {
			t.Errorf("%s: cannot attach a certificate", name)
		}
	}
}

func TestCertNotifier(t *testing.T) {
	_, soon := certifiedKey(t, 10*time.Minute)
	_, later := certifiedKey(t, time.Hour)
	_, gone := certifiedKey(t, -time.Minute)
	key, _ := certifiedKey(t, time.Minute)
	var n certNotifier
	keys := []*sshagent.Key{key, soon, later, gone}
	if got := n.texts(keys, time.Now()); len(got) != 1 || !strings.Contains(got[0], "work expires in 9m") {
		t.Errorf("said %q", got)
	}
	if got := n.texts(keys, time.Now()); len(got) != 0 {
		t.Errorf("said again: %q", got)
	}
	if got := n.texts(keys, time.Now().Add(50*time.Minute)); len(got) != 1 {
		t.Errorf("said of the other: %q", got)
	}
}

func TestNotifyPolicy_certExpiry(t *testing.T) {
	p := NotifyPolicy{CertExpiry: true}
	if got := decodeNotifyPolicy(p.encode()); !got.CertExpiry || got.On {
		t.Errorf("%+v", got)
	}
	// What an older tray saved.
	if got := decodeNotifyPolicy([]byte("10\nSHA256:x")); !got.On || got.CertExpiry || !got.Marked["SHA256:x"] {
		t.Errorf("%+v", got)
	}
}

func TestSettingsCaption_pageant(t *testing.T) {
	was := pageantServes
	t.Cleanup(func() { pageantServes = was })
	s := config.CoreSettings{PageantEmulation: true}
	pageantServes = func() (bool, bool) { return true, false }
	if got := settingsCaptionFor(idSetPageantCaption, s, nil); !strings.HasPrefix(got, "Pageant: window ✓  pipe ✗") {
		t.Errorf("caption %q", got)
	}
	pageantServes = func() (bool, bool) { return false, false }
	if got := settingsCaptionFor(idSetPageantCaption, s, nil); got != settingsCaptions[idSetPageantCaption] {
		t.Errorf("not answering: %q", got)
	}
}
