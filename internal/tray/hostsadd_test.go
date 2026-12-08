package tray

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/knownhosts"
	ssh "golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

func authorized(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestSortHosts(t *testing.T) {
	a, b := hostKey(t), hostKey(t)
	entries := knownhosts.Parse([]byte(xknownhosts.HashHostname("h.example") + " " + authorized(a) + "\n" +
		"b.example " + authorized(b) + "\nA.example " + authorized(a) + "\nc.example " + authorized(b) + "\n"))
	lines := func(o hostsOrder) []int {
		es := slices.Clone(entries)
		sortHosts(es, o)
		var out []int
		for _, e := range es {
			out = append(out, e.Line)
		}
		return out
	}
	for _, tc := range []struct {
		o    hostsOrder
		want []int
	}{
		{hostsByLine, []int{1, 2, 3, 4}},
		{hostsOrder{3, true}, []int{4, 3, 2, 1}},
		{hostsOrder{0, false}, []int{3, 2, 4, 1}}, // hashed last, and case is not minded
		{hostsOrder{0, true}, []int{4, 2, 3, 1}},  // hashed last either way
	} {
		if got := lines(tc.o); !slices.Equal(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.o, got, tc.want)
		}
	}
	// Ties stay in the file's order, whichever way.
	byKey := lines(hostsOrder{2, false})
	if slices.Index(byKey, 1) > slices.Index(byKey, 3) || slices.Index(byKey, 2) > slices.Index(byKey, 4) {
		t.Errorf("by fingerprint: %v", byKey)
	}
	desc := lines(hostsOrder{2, true})
	if slices.Index(desc, 1) > slices.Index(desc, 3) {
		t.Errorf("by fingerprint, from the last: %v", desc)
	}

	o := hostsByLine.clicked(3)
	if o != (hostsOrder{3, true}) || o.clicked(3) != hostsByLine || o.clicked(1) != (hostsOrder{col: 1}) {
		t.Errorf("%+v", o)
	}
}

func TestReadHostAddr(t *testing.T) {
	for text, want := range map[string]string{
		"server.example":       "server.example:22",
		" me@10.0.0.1:2222 \n": "10.0.0.1:2222",
		"[::1]:2200":           "[::1]:2200",
	} {
		if addr, err := readHostAddr(text); err != nil || addr != want {
			t.Errorf("%q: %q, %v", text, addr, err)
		}
	}
	for text, want := range map[string]string{"": "type the host", "bad/host": "is not a host", "a b": "is not a host"} {
		if _, err := readHostAddr(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestReadHostLines(t *testing.T) {
	k := hostKey(t)
	pasted := "# a.example:22 SSH-2.0-OpenSSH_9.6\r\na.example " + authorized(k) + "\r\n\r\n@revoked [b.example]:2222,10.0.0.2 " + authorized(k) + " old one\n"
	entries, err := readHostLines(pasted)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%d, %v", len(entries), err)
	}
	if e := entries[1]; e.Marker != "revoked" || !slices.Equal(e.Hosts, []string{"[b.example]:2222", "10.0.0.2"}) || e.Comment != "old one" {
		t.Errorf("%+v", e)
	}
	for text, want := range map[string]string{
		"":                             "no keys",
		"server.example":               "line 1 is not",
		"a.example x\n" + "junk":       "line 1 is not",
		authorized(k):                  "line 1 is a key without a host",
		"# only a note\n# and another": "no keys",
	} {
		if _, err := readHostLines(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestScanPlan(t *testing.T) {
	known, other, fresh := hostKey(t), hostKey(t), ecdsaHostKey(t)
	existing := knownhosts.Parse([]byte("a.example " + authorized(known) + "\n[b.example]:2222 " + authorized(known) + "\n"))

	p := scanPlan(existing, "a.example:22", []ssh.PublicKey{known, fresh})
	if p.host != "a.example" || len(p.add) != 1 || p.already != 1 || p.add[0].Hosts[0] != "a.example" {
		t.Fatalf("%+v", p)
	}
	q := p.question()
	if !strings.Contains(q, "Add 1 key for a.example") || !strings.Contains(q, ssh.FingerprintSHA256(fresh)) ||
		strings.Contains(q, ssh.FingerprintSHA256(known)) || !strings.Contains(q, "1 key there already is left") {
		t.Error(q)
	}

	p = scanPlan(existing, "b.example:2222", []ssh.PublicKey{other})
	if len(p.add) != 0 || len(p.changed) != 1 || p.question() != "" {
		t.Fatalf("%+v", p)
	}
	if status, warning := p.outcome(); !strings.Contains(status, "not the one") || !strings.Contains(warning, "[b.example]:2222") || !strings.Contains(warning, "posing") {
		t.Error(status, warning)
	}

	p = scanPlan(existing, "a.example:22", []ssh.PublicKey{other, fresh})
	if q := p.question(); len(p.add) != 1 || !strings.Contains(q, "Not added") || !strings.Contains(q, ssh.FingerprintSHA256(other)) {
		t.Error(q)
	}

	p = scanPlan(existing, "a.example:22", []ssh.PublicKey{known})
	if status, warning := p.outcome(); p.question() != "" || warning != "" || !strings.Contains(status, "every key a.example") {
		t.Error(status, warning)
	}
}

func TestPastePlan(t *testing.T) {
	known, other := hostKey(t), hostKey(t)
	existing := knownhosts.Parse([]byte("a.example " + authorized(known) + "\n"))
	pasted, err := readHostLines("a.example " + authorized(known) + "\na.example " + authorized(other) + "\nc.example " + authorized(other) + "\nc.example " + authorized(other) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	p := pastePlan(existing, pasted)
	if len(p.add) != 2 || p.already != 2 || len(p.changed) != 1 {
		t.Fatalf("%+v", p)
	}
	q := p.question()
	if !strings.Contains(q, "Add 2 keys to known_hosts") || !strings.Contains(q, "c.example") || !strings.Contains(q, "2 keys there already are left") ||
		!strings.Contains(q, "For 1 of these") || !strings.Contains(q, "known_hosts.old") {
		t.Error(q)
	}
	if p.added() != "Added 2 keys to known_hosts." {
		t.Error(p.added())
	}
	if status, _ := pastePlan(existing, pasted[:1]).outcome(); status != "known_hosts has those keys already." {
		t.Error(status)
	}
}

// A long list is cut short, with what was left out counted.
func TestKeyLinesAreCut(t *testing.T) {
	var entries []knownhosts.Entry
	for range maxAddShown + 3 {
		entries = append(entries, knownhosts.Entry{Hosts: []string{"h"}, Key: hostKey(t)})
	}
	if s := keyLines(entries, true); !strings.HasSuffix(s, "…and 3 more") || strings.Count(s, "SHA256:") != maxAddShown {
		t.Error(s)
	}
}

// A name with control characters in it cannot pass for the dialog's own words.
func TestPastedNamesAreCleaned(t *testing.T) {
	e := knownhosts.Entry{Hosts: []string{"a" + string(rune(0x202e)) + "example"}, Key: hostKey(t)}
	if s := keyLines([]knownhosts.Entry{e}, true); strings.ContainsRune(s, rune(0x202e)) {
		t.Errorf("%q", s)
	}
}

func ecdsaHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
