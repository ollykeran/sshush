package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

var frontEndClient = Client{Via: ViaPipe, Exe: "sshush"}

// testCert is a certificate for pub from ca.
func testCert(t *testing.T, ca ssh.Signer, pub ssh.PublicKey, validFor time.Duration) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: "alice@corp", ValidPrincipals: []string{"alice"},
		ValidBefore: uint64(time.Now().Add(validFor).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckCertificate(t *testing.T) {
	_, ca := testSigner(t)
	_, key := testSigner(t)
	_, other := testSigner(t)
	good := testCert(t, ca, key.PublicKey(), time.Hour)
	if err := CheckCertificate(good, key.PublicKey()); err != nil {
		t.Errorf("a good certificate: %v", err)
	}
	if err := CheckCertificate(good, other.PublicKey()); !errors.Is(err, ErrCertMismatch) {
		t.Errorf("another key's: %v", err)
	}
	if err := CheckCertificate(testCert(t, ca, key.PublicKey(), -time.Hour), key.PublicKey()); !errors.Is(err, ErrCertExpired) {
		t.Errorf("expired: %v", err)
	}
	forged := *good
	forged.ValidPrincipals = []string{"root"}
	if err := CheckCertificate(&forged, key.PublicKey()); !errors.Is(err, ErrCertInvalid) {
		t.Errorf("changed after it was signed: %v", err)
	}
	if err := CheckCertificate(&ssh.Certificate{}, key.PublicKey()); !errors.Is(err, ErrCertInvalid) {
		t.Errorf("empty: %v", err)
	}
	forever := *good
	forever.ValidBefore = ssh.CertTimeInfinity
	if CertExpired(&forever, time.Now()) || !CertExpiry(&forever).IsZero() {
		t.Error("one that never expires has expired")
	}
}

func TestCertLines(t *testing.T) {
	_, ca := testSigner(t)
	_, key := testSigner(t)
	cert := testCert(t, ca, key.PublicKey(), 3*time.Hour+time.Minute)
	cert.KeyId = "evil\x1b[2J"
	got := strings.Join(CertLines(cert, time.Now()), "\n")
	for _, want := range []string{`evil\x1b[2J`, "Principals: alice", "expires in 3h", ssh.FingerprintSHA256(ca.PublicKey())} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in:\n%s", want, got)
		}
	}
}

func TestKeysAgent_certificateBesideAndExpiry(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	_, ca := testSigner(t)
	path := writeKeyFile(t, dir, priv)
	cert := testCert(t, ca, signer.PublicKey(), 2*time.Second)
	if err := os.WriteFile(path+"-cert.pub", ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	k := NewKeysAgent([]string{path}, "", &log)
	var expired []string
	k.OnCertExpired(func(fp, _ string, _ *ssh.Certificate) { expired = append(expired, fp) })
	if list, _ := k.List(); len(list) != 2 {
		t.Fatalf("listed %d, want the key and its certificate", len(list))
	}
	if sig, err := k.Sign(cert, []byte("x")); err != nil || signer.PublicKey().Verify([]byte("x"), sig) != nil {
		t.Errorf("sign with the certificate: %v", err)
	}
	time.Sleep(time.Until(CertExpiry(cert)) + 50*time.Millisecond)
	if _, err := k.Sign(cert, []byte("x")); err == nil {
		t.Error("signed with an expired certificate")
	}
	if list, _ := k.List(); len(list) != 1 {
		t.Errorf("listed %d after it expired, want the key", len(list))
	}
	if len(expired) != 1 || expired[0] != KeyFingerprint(signer.PublicKey()) || !strings.Contains(log.String(), "expired") {
		t.Errorf("said of %v, logged %q", expired, log.String())
	}
}

func writeKeyFile(t *testing.T, dir string, priv ed25519.PrivateKey) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(priv, "k")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSetCertificate(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	_, ca := testSigner(t)
	_, ca2 := testSigner(t)
	k := NewKeysAgent(nil, "", nil)
	a := WithClient(k, frontEndClient, &memorySink{})
	set := func(a sshagent.ExtendedAgent, cert *ssh.Certificate) error {
		resp, err := a.Extension(ExtensionOp, EncodeOpRequest(OpSetCertificate, cert.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeOpResponse(resp)
		return err
	}
	first := testCert(t, ca, signer.PublicKey(), time.Hour)
	if err := set(a, first); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("before the key is there: %v", err)
	}
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	second := testCert(t, ca, signer.PublicKey(), 2*time.Hour)
	for _, cert := range []*ssh.Certificate{first, testCert(t, ca2, signer.PublicKey(), time.Hour), second} {
		if err := set(a, cert); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := a.List()
	if len(list) != 3 {
		t.Errorf("listed %d, want the key and one certificate from each CA", len(list))
	}
	if _, err := a.Sign(first, []byte("x")); err == nil {
		t.Error("the replaced certificate still signs")
	}
	if _, err := a.Sign(second, []byte("x")); err != nil {
		t.Errorf("the new one does not: %v", err)
	}
	if err := set(a, testCert(t, ca, signer.PublicKey(), -time.Hour)); !errors.Is(err, ErrBadRequest) {
		t.Errorf("expired: %v", err)
	}
	for _, c := range []Client{{Via: ViaPipe, Exe: "ssh"}, {Via: ViaForwarded, Exe: "sshush"}} {
		if err := set(WithClient(k, c, nil), second); !errors.Is(err, ErrRefused) {
			t.Errorf("from %+v: %v", c, err)
		}
	}
}

// A certificate must not be a way around what its key needs to be asked.
func TestCertificate_hasItsKeysPolicy(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	_, ca := testSigner(t)
	cert := testCert(t, ca, signer.PublicKey(), time.Hour)
	k := NewKeysAgent(nil, "", nil)
	a := WithClient(k, frontEndClient, nil)
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, ConfirmBeforeUse: true}); err != nil {
		t.Fatal(err)
	}
	if err := k.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, Certificate: cert}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign(cert, []byte("x")); !errors.Is(err, errNeedsApproval) {
		t.Errorf("sign with the certificate: %v", err)
	}
}

// hop and constraint build what ssh-add -h sends.
func hop(user, host string, isCA bool, keys ...ssh.PublicKey) []byte {
	b := ssh.Marshal(struct {
		User, Host string
		Reserved   []byte
	}{user, host, nil})
	for _, k := range keys {
		b = append(b, ssh.Marshal(struct {
			Blob []byte
			CA   bool
		}{k.Marshal(), isCA})...)
	}
	return b
}

func constraint(from, to []byte) []byte {
	c := ssh.Marshal(struct{ From, To, Reserved []byte }{from, to, nil})
	return ssh.Marshal(struct{ C []byte }{c})
}

func restrict(details ...[]byte) []sshagent.ConstraintExtension {
	return []sshagent.ConstraintExtension{{ExtensionName: extensionDestinations, ExtensionDetails: bytes.Join(details, nil)}}
}

// authData is what ssh signs to sign in as user.
func authData(session, user string, key, hostKey ssh.PublicKey) []byte {
	method := "publickey"
	if hostKey != nil {
		method = "publickey-hostbound-v00@openssh.com"
	}
	b := ssh.Marshal(struct {
		Session               []byte
		Type                  byte
		User, Service, Method string
		Signed                bool
		Algorithm             string
		Key                   []byte
	}{[]byte(session), 50, user, "ssh-connection", method, true, key.Type(), key.Marshal()})
	if hostKey != nil {
		b = append(b, ssh.Marshal(struct{ K []byte }{hostKey.Marshal()})...)
	}
	return b
}

func bindTo(t *testing.T, a sshagent.ExtendedAgent, host ssh.Signer, session string, forwarding bool) error {
	t.Helper()
	sig, err := host.Sign(rand.Reader, []byte(session))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Extension(ExtensionSessionBind, ssh.Marshal(struct {
		Key, ID, Sig []byte
		Forwarding   bool
	}{host.PublicKey().Marshal(), []byte(session), ssh.Marshal(sig), forwarding}))
	return err
}

func TestDestinations_parseFailsClosed(t *testing.T) {
	_, h := testSigner(t)
	k := h.PublicKey()
	good := constraint(hop("", "", false), hop("git", "host", false, k))
	for name, exts := range map[string][]sshagent.ConstraintExtension{
		"unknown":          {{ExtensionName: "foo@example.com"}},
		"none":             restrict(nil),
		"truncated":        restrict(good[:len(good)-1]),
		"trailing":         restrict(good, []byte{0}),
		"no destination":   restrict(constraint(hop("", "", false), hop("", "", false))),
		"host without key": restrict(constraint(hop("", "", false), hop("", "host", false))),
		"key without host": restrict(constraint(hop("", "", false, k), hop("", "host", false, k))),
		"user in from":     restrict(constraint(hop("bob", "jump", false, k), hop("", "host", false, k))),
		"twice":            append(restrict(good), restrict(good)...),
		"too many":         restrict(bytes.Repeat(good, maxDestinations+1)),
	} {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		a := NewKeysAgent(nil, "", nil)
		if err := a.Add(sshagent.AddedKey{PrivateKey: priv, ConstraintExtensions: exts}); err == nil {
			t.Errorf("%s: taken", name)
		}
		if list, _ := a.List(); len(list) != 0 {
			t.Errorf("%s: the key is in the agent", name)
		}
	}
	d, err := DestinationsOf(restrict(good))
	if err != nil || strings.Join(d.Lines(), " ") != "git@host" {
		t.Errorf("a good one: %v, %v", d, err)
	}
	// What was stored and does not parse allows nothing, rather than all.
	if d := StoredDestinations([]byte{1}); d == nil || d.allows(nil, k, "") || d.allows(nil, nil, "") {
		t.Error("a broken stored constraint allows something")
	}
}

// Here -> jump -> inner, after the examples in OpenSSH's agent-restrict.
func TestDestinations_enforced(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	key := signer.PublicKey()
	_, jump := testSigner(t)
	_, inner := testSigner(t)
	_, evil := testSigner(t)
	j, i := jump.PublicKey(), inner.PublicKey()

	toJump := constraint(hop("", "", false), hop("alice", "jump", false, j))
	throughJump := constraint(hop("", "jump", false, j), hop("", "inner", false, i))
	k := NewKeysAgent(nil, "", nil)
	if err := k.Add(sshagent.AddedKey{PrivateKey: priv, ConstraintExtensions: restrict(toJump, throughJump)}); err != nil {
		t.Fatal(err)
	}
	type bind struct {
		host    ssh.Signer
		session string
		forward bool
	}
	for _, tc := range []struct {
		name   string
		binds  []bind
		data   []byte
		listed bool
		signed bool
	}{
		{"unbound", nil, authData("s1", "alice", key, nil), true, false},
		{"to jump", []bind{{jump, "s1", false}}, authData("s1", "alice", key, nil), true, true},
		{"to jump, hostbound", []bind{{jump, "s1", false}}, authData("s1", "alice", key, j), true, true},
		{"as another user", []bind{{jump, "s1", false}}, authData("s1", "bob", key, nil), true, false},
		{"hostbound to another", []bind{{jump, "s1", false}}, authData("s1", "alice", key, i), true, false},
		{"another session", []bind{{jump, "s1", false}}, authData("s2", "alice", key, nil), true, false},
		{"another key's request", []bind{{jump, "s1", false}}, authData("s1", "alice", i, nil), true, false},
		{"not a login", []bind{{jump, "s1", false}}, []byte("data"), true, false},
		{"straight to inner", []bind{{inner, "s1", false}}, authData("s1", "alice", key, nil), false, false},
		{"elsewhere", []bind{{evil, "s1", false}}, authData("s1", "alice", key, nil), false, false},
		{"forwarded to jump", []bind{{jump, "s1", true}}, authData("s1", "alice", key, nil), true, false},
		{"through jump to inner", []bind{{jump, "s1", true}, {inner, "s2", false}}, authData("s2", "bob", key, i), true, true},
		{"through jump, not hostbound", []bind{{jump, "s1", true}, {inner, "s2", false}}, authData("s2", "bob", key, nil), true, false},
		{"through jump, elsewhere", []bind{{jump, "s1", true}, {evil, "s2", false}}, authData("s2", "bob", key, evil.PublicKey()), false, false},
		{"through evil to inner", []bind{{evil, "s1", true}, {inner, "s2", false}}, authData("s2", "bob", key, i), false, false},
		{"forwarded on to inner", []bind{{jump, "s1", true}, {inner, "s2", true}}, authData("s2", "bob", key, i), false, false},
	} {
		a := WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil)
		for _, b := range tc.binds {
			if err := bindTo(t, a, b.host, b.session, b.forward); err != nil {
				t.Fatalf("%s: bind: %v", tc.name, err)
			}
		}
		list, err := a.List()
		if err != nil || (len(list) == 1) != tc.listed {
			t.Errorf("%s: listed %d (%v), want %v", tc.name, len(list), err, tc.listed)
		}
		if _, err := a.Sign(key, tc.data); (err == nil) != tc.signed {
			t.Errorf("%s: sign: %v, want %v", tc.name, err, tc.signed)
		}
	}

	// A bind that failed leaves nothing allowed.
	a := WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil)
	if _, err := a.Extension(ExtensionSessionBind, []byte("x")); err == nil {
		t.Error("a malformed bind was taken")
	}
	if list, _ := a.List(); len(list) != 0 {
		t.Error("listed after a bind that failed")
	}

	// Its certificate is held to the same.
	_, ca := testSigner(t)
	cert := testCert(t, ca, key, time.Hour)
	if err := k.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	a = WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil)
	if err := bindTo(t, a, jump, "s1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign(cert, authData("s1", "alice", cert, nil)); err != nil {
		t.Errorf("certificate at jump: %v", err)
	}
	a = WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil)
	if err := bindTo(t, a, evil, "s1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign(cert, authData("s1", "alice", cert, nil)); !errors.Is(err, errDestination) {
		t.Errorf("certificate elsewhere: %v", err)
	}

	// Removing the key and adding it again, as a rename does, keeps them; the
	// agent being emptied does not.
	_ = k.Remove(key)
	_ = k.Add(sshagent.AddedKey{PrivateKey: priv})
	if k.Destinations(KeyFingerprint(key)) == nil {
		t.Error("a rename lifted the constraints")
	}
	_ = k.RemoveAll()
	if k.Destinations(KeyFingerprint(key)) != nil {
		t.Error("the constraints outlived RemoveAll")
	}
}

func TestDestinations_hostCertificates(t *testing.T) {
	_, ca := testSigner(t)
	_, host := testSigner(t)
	cert := func(change func(*ssh.Certificate)) *ssh.Certificate {
		c := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"*.example.com"}, ValidBefore: ssh.CertTimeInfinity}
		if change != nil {
			change(c)
		}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		return c
	}
	h := destHop{host: "web.Example.com", keys: []destKey{{ca.PublicKey().Marshal(), true}}}
	if !h.matches(cert(nil)) {
		t.Error("a certificate from the CA for the host does not match")
	}
	for name, c := range map[string]*ssh.Certificate{
		"another host":  cert(func(c *ssh.Certificate) { c.ValidPrincipals = []string{"db.example.com"} }),
		"any host":      cert(func(c *ssh.Certificate) { c.ValidPrincipals = nil }),
		"a user's":      cert(func(c *ssh.Certificate) { c.CertType = ssh.UserCert }),
		"expired":       cert(func(c *ssh.Certificate) { c.ValidBefore = 1 }),
		"with options":  cert(func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"x": "y"} }),
		"not yet valid": cert(func(c *ssh.Certificate) { c.ValidAfter = uint64(time.Now().Add(time.Hour).Unix()) }),
	} {
		if h.matches(c) {
			t.Errorf("%s: matched", name)
		}
	}
	if h.matches(ca.PublicKey()) || h.matches(host.PublicKey()) {
		t.Error("a plain key matched a CA")
	}
}

func TestSessionBind_refuses(t *testing.T) {
	_, host := testSigner(t)
	fresh := func() sshagent.ExtendedAgent {
		return WithClient(NewKeysAgent(nil, "", nil), Client{Via: ViaPipe, Exe: "ssh"}, nil)
	}
	a := fresh()
	if err := bindTo(t, a, host, "s", true); err != nil {
		t.Fatal(err)
	}
	if err := bindTo(t, a, host, "s", true); err == nil {
		t.Error("a session was bound twice")
	}
	a = fresh()
	_ = bindTo(t, a, host, "s", false)
	if err := bindTo(t, a, host, "t", true); err == nil {
		t.Error("bound again after being bound to sign in")
	}
	a = fresh()
	for i := range maxBound {
		if err := bindTo(t, a, host, fmt.Sprint(i), true); err != nil {
			t.Fatalf("hop %d: %v", i+1, err)
		}
	}
	if err := bindTo(t, a, host, "one more", true); err == nil {
		t.Errorf("more than %d hops", maxBound)
	}
}

func TestSignEvent_namesTheHost(t *testing.T) {
	was := hostName
	hostName = func(ssh.PublicKey) string { return "github.com" }
	t.Cleanup(func() { hostName = was })
	_, host := testSigner(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	k := NewKeysAgent(nil, "", nil)
	_ = k.Add(sshagent.AddedKey{PrivateKey: priv})
	sink := &memorySink{}
	a := WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, sink)
	_ = bindTo(t, a, host, "s", false)
	if _, err := a.Sign(signer.PublicKey(), authData("s", "git", signer.PublicKey(), nil)); err != nil {
		t.Fatal(err)
	}
	if e := sink.last(t); e.HostName != "github.com" {
		t.Errorf("%+v", e)
	}
}

func TestMatchPattern(t *testing.T) {
	for _, tc := range []struct {
		s, p string
		want bool
	}{{"a", "a", true}, {"ab", "a", false}, {"", "*", true}, {"abc", "a*c", true}, {"abcd", "a*c", false}, {"abc", "a?c", true},
		{"aXbXc", "a*X*c", true}, {"", "?", false}, {"a", "", false}, {"a", "a**", true}} {
		if got := matchPattern(tc.s, tc.p); got != tc.want {
			t.Errorf("matchPattern(%q, %q) = %v", tc.s, tc.p, got)
		}
	}
}
