package agent

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

type metaKeeper struct {
	used map[string]bool // whether with SHA-1
	meta map[string]KeyMeta
}

func (m *metaKeeper) AllKeyMeta() (map[string]KeyMeta, error) { return m.meta, nil }
func (m *metaKeeper) EditKeyMeta(fp string, e KeyMetaEdit) error {
	k := m.meta[fp]
	e.Apply(&k)
	m.meta[fp] = k
	return nil
}
func (m *metaKeeper) KeyUsed(fp string, sha1 bool) { m.used[fp] = sha1 }

// login is what a client signs to sign in.
func login() []byte {
	b := ssh.Marshal(struct{ ID []byte }{[]byte("session")})
	return append(b, 50)
}

func TestKeyUsed(t *testing.T) {
	k := NewKeysAgent(nil, "", nil)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(&priv.PublicKey)
	fp := ssh.FingerprintSHA256(pub)
	for name, c := range map[string]struct {
		exe        string
		data       []byte
		flags      sshagent.SignatureFlags
		used, sha1 bool
	}{
		"ssh":                 {"/usr/bin/ssh", login(), sshagent.SignatureFlagRsaSha512, true, false},
		"old ssh":             {"/usr/bin/ssh", login(), 0, true, true},
		"another message":     {"/usr/bin/git", []byte("SSHSIG"), 0, true, false},
		"selftest":            {"/usr/bin/sshush", login(), 0, false, false},
		"signing":             {"/usr/bin/sshush-sign", []byte("SSHSIG"), 0, true, false},
		"a tray's":            {`C:\x\sshush-tray.exe`, login(), 0, false, false},
		"a program not known": {"", login(), sshagent.SignatureFlagRsaSha256, true, false},
	} {
		m := &metaKeeper{used: map[string]bool{}}
		a := WithClient(k, Client{Exe: c.exe, Via: ViaUnix}, nil, WithKeyMeta(m))
		if _, err := a.SignWithFlags(pub, c.data, c.flags); err != nil {
			t.Fatal(err)
		}
		sha1, used := m.used[fp]
		if used != c.used || sha1 != c.sha1 {
			t.Errorf("%s: used %v, with SHA-1 %v", name, used, sha1)
		}
	}
	_, other := testSigner(t)
	m := &metaKeeper{used: map[string]bool{}}
	if _, err := WithClient(k, Client{}, nil, WithKeyMeta(m)).Sign(other.PublicKey(), login()); err == nil || len(m.used) != 0 {
		t.Errorf("a key that did not sign was used: %v", err)
	}
}

func TestKeyMetaOps(t *testing.T) {
	k := NewKeysAgent(nil, "", nil)
	priv, s := testSigner(t)
	if err := k.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(s.PublicKey())
	m := &metaKeeper{meta: map[string]KeyMeta{}}
	front := Client{Exe: "/usr/bin/sshush", Via: ViaUnix}
	op := func(c Client, o byte, payload any) ([]byte, error) {
		t.Helper()
		b, _ := json.Marshal(payload)
		resp, err := WithClient(k, c, nil, WithKeyMeta(m)).Extension(ExtensionOp, EncodeOpRequest(o, b))
		if err != nil {
			t.Fatal(err)
		}
		return DecodeOpResponse(resp)
	}
	notes := "n"
	edit := keyMetaMessage{fp, KeyMetaEdit{Notes: &notes}}
	if _, err := op(front, OpEditKeyMeta, edit); err != nil || m.meta[fp].Notes != "n" {
		t.Errorf("got %+v, %v", m.meta, err)
	}
	if data, err := op(front, OpKeyMeta, nil); err != nil || !strings.Contains(string(data), `"n"`) {
		t.Errorf("got %s, %v", data, err)
	}
	// When keys are used, and what is noted of them, is nobody else's business.
	for _, c := range []Client{{Exe: "/usr/bin/ssh", Via: ViaUnix}, {Exe: "/usr/bin/sshush", Via: ViaForwarded}, {Exe: "sshush", Via: ViaPageant}} {
		for _, o := range []byte{OpKeyMeta, OpEditKeyMeta, OpRotateKey, OpMergeVault} {
			if _, err := op(c, o, edit); !errors.Is(err, ErrRefused) {
				t.Errorf("op %d for %+v: %v", o, c, err)
			}
		}
	}
	if _, err := op(front, OpEditKeyMeta, keyMetaMessage{"SHA256:x", edit.Edit}); !errors.Is(err, ErrIdentityNotFound) {
		t.Errorf("a key the agent does not hold: %v", err)
	}
	long := strings.Repeat("x", maxNotes+1)
	if _, err := op(front, OpEditKeyMeta, keyMetaMessage{fp, KeyMetaEdit{Notes: &long}}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("notes that are too long: %v", err)
	}
	if err := k.Lock([]byte("p")); err != nil {
		t.Fatal(err)
	}
	if _, err := op(front, OpKeyMeta, nil); !errors.Is(err, ErrVaultLocked) {
		t.Errorf("a locked agent tells: %v", err)
	}
}

func TestKeyMetaEdit_Check(t *testing.T) {
	str := func(s string) *string { return &s }
	for name, e := range map[string]KeyMetaEdit{
		"date":       {ExpiresOn: str("tomorrow")},
		"no day":     {RetireOn: str("2027-02-30")},
		"tag":        {Tags: &[]string{"a b"}},
		"comma":      {Tags: &[]string{"a,b"}},
		"empty tag":  {Tags: &[]string{""}},
		"escape":     {Notes: str("\x1b[2J")},
		"not UTF-8":  {Notes: str("\xff")},
		"replacedBy": {ReplacedBy: str("x")},
	} {
		if e.Check() == nil {
			t.Errorf("%s was taken", name)
		}
	}
	ok := KeyMetaEdit{ExpiresOn: str("2028-02-29"), RetireOn: str(""), Tags: &[]string{"büro"}, Notes: str("a\nb"), ReplacedBy: str("")}
	if err := ok.Check(); err != nil {
		t.Error(err)
	}
}
