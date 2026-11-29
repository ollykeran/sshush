package hygiene

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
)

var now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func rsaKey(t *testing.T, bits int) ssh.PublicKey {
	t.Helper()
	n := new(big.Int).SetBit(big.NewInt(1), bits-1, 1) // only its size matters
	k, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	return k
}

func ecKey(t *testing.T, c elliptic.Curve) ssh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(&priv.PublicKey)
	return k
}

func TestCheck_keys(t *testing.T) {
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	for name, c := range map[string]struct {
		key  Key
		want map[string]Severity
	}{
		"ed25519":      {Key{Public: edKey(t)}, nil},
		"dsa":          {Key{Type: "ssh-dss"}, map[string]Severity{"key.dsa": Bad}},
		"rsa 1024":     {Key{Public: rsaKey(t, 1024)}, map[string]Severity{"key.rsa-short": Bad}},
		"rsa 2048":     {Key{Public: rsaKey(t, 2048)}, map[string]Severity{"key.rsa-short": Warn}},
		"rsa 3072":     {Key{Public: rsaKey(t, 3072)}, nil},
		"p-256":        {Key{Public: ecKey(t, elliptic.P256())}, map[string]Severity{"key.ecdsa-p256": Note}},
		"p-384":        {Key{Public: ecKey(t, elliptic.P384())}, nil},
		"sha-1":        {Key{Public: rsaKey(t, 4096), Meta: agent.KeyMeta{LastSHA1: ago(3)}}, map[string]Severity{"key.sha1": Warn}},
		"sha-1 once":   {Key{Public: rsaKey(t, 4096), Meta: agent.KeyMeta{LastSHA1: ago(100)}}, nil},
		"unused":       {Key{Public: edKey(t), Meta: agent.KeyMeta{UseSince: ago(400), AddedAt: ago(300), LastUsed: ago(200)}}, map[string]Severity{"key.stale": Warn}},
		"used":         {Key{Public: edKey(t), Meta: agent.KeyMeta{UseSince: ago(400), LastUsed: ago(20)}}, nil},
		"unknown":      {Key{Public: edKey(t), Meta: agent.KeyMeta{AddedAt: ago(300)}}, nil},
		"not yet":      {Key{Public: edKey(t), Meta: agent.KeyMeta{AddedAt: ago(300), UseSince: ago(10)}}, nil},
		"new":          {Key{Public: edKey(t), Meta: agent.KeyMeta{UseSince: ago(400), AddedAt: ago(10)}}, nil},
		"old":          {Key{Public: edKey(t), Meta: agent.KeyMeta{AddedAt: ago(4 * 365)}}, map[string]Severity{"key.old": Warn}},
		"reminder":     {Key{Public: edKey(t), Meta: agent.KeyMeta{ExpiresOn: "2026-11-29"}}, map[string]Severity{"key.expired": Warn}},
		"reminder not": {Key{Public: edKey(t), Meta: agent.KeyMeta{ExpiresOn: "2026-11-30"}}, nil},
		"retiring":     {Key{Type: "ssh-dss", Meta: agent.KeyMeta{RetireOn: "2026-12-30"}}, nil},
		"retired":      {Key{Type: "ssh-dss", Meta: agent.KeyMeta{RetireOn: "2026-11-01"}}, map[string]Severity{"key.retire": Warn}},
	} {
		t.Run(name, func(t *testing.T) {
			c.key.Fingerprint, c.key.Comment = "SHA256:x", "k"
			got := map[string]Severity{}
			for _, f := range Check(Input{Keys: []Key{c.key}}, DefaultLimits, now) {
				got[f.ID] = f.Severity
			}
			if len(got) != len(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
			for id, s := range c.want {
				if got[id] != s {
					t.Errorf("%s is %q, want %q", id, got[id], s)
				}
			}
		})
	}
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestCheck_rest(t *testing.T) {
	ed := edKey(t)
	fp := ssh.FingerprintSHA256(ed)
	in := Input{
		Keys:      []Key{{Fingerprint: fp, Comment: "a", Public: ed}},
		Files:     []File{{Path: "~/.ssh/b", Fingerprint: fp, Comment: "b", Public: ed}, {Path: "c", Encrypted: true, Unknown: true}, {Path: "d", Public: rsaKey(t, 1024), Encrypted: true, Private: true}},
		Profiles:  map[string][]string{"work": {fp, "SHA256:y"}, "home": {fp}},
		Conflicts: []string{"vault-PC.json"}, Others: []string{"vault-OLD.json"}, Synced: "OneDrive",
	}
	got := Check(in, DefaultLimits, now)
	want := []string{"file.plain", "file.readable", "key.duplicate", "key.profiles", "key.rsa-short", "vault.conflict", "vault.synced"}
	if !slices.Equal(ids(got), want) {
		t.Errorf("got %v", ids(got))
	}
	if !slices.IsSortedFunc(got, func(a, b Finding) int { return a.Severity.rank() - b.Severity.rank() }) {
		t.Error("the worst do not come first")
	}
	if n := Count(got, Bad); n != 2 {
		t.Errorf("%d are bad", n)
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := keys.Generate("ed25519", 0, "a comment")
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.SavePair(dir, "id", priv, pub); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "text"), []byte("no key"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := filepath.Join(dir, "id")
	got := files([]string{id, id, filepath.Join(dir, "text"), filepath.Join(dir, "gone"), dir, ""})
	if len(got) != 1 || got[0].Encrypted || !got[0].Private || got[0].Comment != "a comment" || got[0].Fingerprint == "" {
		t.Errorf("got %+v", got)
	}
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Second: "less than a minute", 90 * time.Second: "1 minute", 5 * time.Hour: "5 hours",
		30 * Day: "30 days", 100 * Day: "3 months", 3 * Year: "3 years",
	} {
		if got := Ago(now.Add(-d), now); got != want {
			t.Errorf("%v is %q, want %q", d, got, want)
		}
	}
}
