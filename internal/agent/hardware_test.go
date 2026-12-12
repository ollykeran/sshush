package agent

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func emulate(t *testing.T) *hwemu.Device {
	t.Helper()
	d := &hwemu.Device{}
	t.Cleanup(hw.Use(d.Providers()))
	return d
}

func skKey(t *testing.T, typ string) *hw.Key {
	t.Helper()
	k, err := hw.CreateFIDO(hw.FIDOOptions{Type: typ})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func tpmKey(t *testing.T, protect string) *hw.Key {
	t.Helper()
	k, err := hw.CreateTPM(hw.TPMECDSA, protect)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keysAgent() *KDFLockedKeyring { return NewKeysAgent(nil, "", nil) }

// session is a Session with ext, as from sshush itself.
func session(t *testing.T, ext sshagent.ExtendedAgent, opts ...ClientOption) *Session {
	t.Helper()
	dial := func() (net.Conn, error) {
		near, far := net.Pipe()
		go ServeClient(ext, far, Client{Via: ViaPipe, Exe: "sshush.exe"}, nil, opts...)
		return near, nil
	}
	near, _ := dial()
	t.Cleanup(func() { near.Close() })
	return &Session{conn: near, client: sshagent.NewClient(near), redial: dial}
}

func hwCert(t *testing.T, pub ssh.PublicKey) *ssh.Certificate {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	ca, _ := ssh.NewSignerFromKey(priv)
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: "id", ValidPrincipals: []string{"me"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(strings.NewReader(strings.Repeat("x", 999)), ca); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHardwareKeysInAKeysAgent(t *testing.T) {
	emulate(t)
	for _, k := range []*hw.Key{skKey(t, ssh.KeyAlgoSKED25519), skKey(t, ssh.KeyAlgoSKECDSA256), tpmKey(t, "")} {
		ext := keysAgent()
		s := session(t, ext)
		if err := s.Add(sshagent.AddedKey{PrivateKey: k, Comment: "hard"}); err != nil {
			t.Fatal(err)
		}
		list, err := s.List()
		if err != nil || len(list) != 1 || list[0].Comment != "hard" || list[0].Type() != k.Public.Type() {
			t.Fatalf("list: %v %v", list, err)
		}
		sig, err := s.Sign(list[0], []byte("data"))
		if err != nil || k.Public.Verify([]byte("data"), sig) != nil {
			t.Fatalf("sign: %v", err)
		}
		cert := hwCert(t, k.Public)
		if err := s.AddCertificate(sshagent.AddedKey{PrivateKey: k, Comment: "hard"}, cert); err != nil {
			t.Fatal(err)
		}
		if sig, err := s.Sign(cert, []byte("data")); err != nil || k.Public.Verify([]byte("data"), sig) != nil {
			t.Fatalf("sign with the certificate: %v", err)
		}
		if err := s.Lock([]byte("pw")); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Sign(k.Public, []byte("data")); err == nil {
			t.Error("signed while locked")
		}
		if err := s.Add(sshagent.AddedKey{PrivateKey: k}); !errors.Is(err, ErrVaultLocked) {
			t.Errorf("add while locked: %v", err)
		}
		if err := s.Unlock([]byte("pw")); err != nil {
			t.Fatal(err)
		}
		if found, err := s.RemoveByFingerprint(ssh.FingerprintSHA256(k.Public)); !found || err != nil {
			t.Errorf("remove: %v %v", found, err)
		}
		if list, _ := s.List(); len(list) != 0 {
			t.Errorf("left: %v", list)
		}
	}
}

func TestHardwareKeyWaitingDoesNotHoldUpTheAgent(t *testing.T) {
	d := emulate(t)
	ext := keysAgent()
	k := skKey(t, ssh.KeyAlgoSKED25519)
	if err := ext.Add(sshagent.AddedKey{PrivateKey: k}); err != nil {
		t.Fatal(err)
	}
	d.Delay = 300 * time.Millisecond
	done := make(chan error, 1)
	go func() { _, err := ext.Sign(k.Public, []byte("data")); done <- err }()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if _, err := ext.List(); err != nil || time.Since(start) > 150*time.Millisecond {
		t.Errorf("listing took %v (%v)", time.Since(start), err)
	}
	if err := ext.Lock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Error("a signature came out of an agent that was locked meanwhile")
	}
}

func TestHardwareKeyLifetimeAndDevice(t *testing.T) {
	emulate(t)
	ext := keysAgent()
	k := skKey(t, ssh.KeyAlgoSKED25519)
	if err := ext.Add(sshagent.AddedKey{PrivateKey: k, LifetimeSecs: 1}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if list, _ := ext.List(); len(list) != 0 {
		t.Error("the key outlived its lifetime")
	}
	defer hw.Use(hw.Providers{})()
	if err := session(t, ext).Add(sshagent.AddedKey{PrivateKey: k}); !errors.Is(err, ErrNoDevice) {
		t.Errorf("with no device: %v", err)
	}
}

// Adding a key again, as anybody with its file can, must not take away that
// Windows Hello is asked.
func TestAddingAgainKeepsProtection(t *testing.T) {
	d := emulate(t)
	ext := keysAgent()
	k := tpmKey(t, hw.ProtectHello)
	weak := *k
	weak.Protect = ""
	for _, raw := range []*hw.Key{k, &weak} {
		if err := ext.Add(sshagent.AddedKey{PrivateKey: raw}); err != nil {
			t.Fatal(err)
		}
	}
	d.VerifyErr = errors.New("no")
	if _, err := ext.Sign(k.Public, []byte("data")); err == nil {
		t.Error("signed without Windows Hello")
	}
}

func TestHardwareKeyFiles(t *testing.T) {
	emulate(t)
	path := filepath.Join(t.TempDir(), "id.tpmref")
	k := tpmKey(t, hw.ProtectPIN)
	block, _ := hw.MarshalPrivateKey(k, "from a file")
	_ = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	_ = os.WriteFile(path+"-cert.pub", ssh.MarshalAuthorizedKey(hwCert(t, k.Public)), 0o600)
	ext := NewKeysAgent([]string{path}, "", nil)
	list, _ := ext.List()
	if len(list) != 2 || list[0].Comment != "from a file" || len(ext.Pending()) != 0 {
		t.Fatalf("%v %v", list, ext.Pending())
	}
	if err := ext.RescanPending([]string{path}); err != nil || len(ext.Pending()) != 0 {
		t.Errorf("rescan: %v %v", err, ext.Pending())
	}
}

func TestMetaSaysWhatIsInHardware(t *testing.T) {
	d := emulate(t)
	thumb, err := d.Insert("CN=Me", elliptic.P256())
	if err != nil {
		t.Fatal(err)
	}
	ext := keysAgent()
	sk := skKey(t, ssh.KeyAlgoSKED25519)
	_ = ext.Add(sshagent.AddedKey{PrivateKey: sk})
	cards := func() []CardKey { l, _ := hw.ListCards(); return l }
	s := session(t, ext, WithCards(cards), WithKeyMeta(noMeta{}))
	meta, err := s.KeyMeta()
	if err != nil {
		t.Fatal(err)
	}
	if h := meta[ssh.FingerprintSHA256(sk.Public)].Hardware; h == nil || h.String() != "security key, requires touch" {
		t.Errorf("security key: %+v", h)
	}
	if h := meta[ssh.FingerprintSHA256(cards()[0].Public)].Hardware; h == nil || h.Kind != hw.KindCard {
		t.Errorf("card %s: %+v", thumb, h)
	}
}

type noMeta struct{}

func (noMeta) AllKeyMeta() (map[string]KeyMeta, error) { return nil, nil }
func (noMeta) EditKeyMeta(string, KeyMetaEdit) error   { return nil }
func (noMeta) KeyUsed(string, bool)                    {}

func TestCardsAreOfferedWhileUnlocked(t *testing.T) {
	d := emulate(t)
	if _, err := d.Insert("CN=Me", elliptic.P384()); err != nil {
		t.Fatal(err)
	}
	ext := keysAgent()
	cards := WithCards(func() []CardKey { l, _ := hw.ListCards(); return l })
	s := session(t, ext, cards)
	list, err := s.List()
	if err != nil || len(list) != 1 || list[0].Comment != "CN=Me" {
		t.Fatalf("%v %v", list, err)
	}
	pub, _ := ssh.ParsePublicKey(list[0].Blob)
	if sig, err := s.Sign(list[0], []byte("data")); err != nil || pub.Verify([]byte("data"), sig) != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := s.Lock([]byte("pw")); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(); len(list) != 0 {
		t.Error("listed while locked")
	}
	if _, err := s.Sign(list[0], []byte("data")); err == nil {
		t.Error("signed while locked")
	}
	if list, _ := session(t, keysAgent()).List(); len(list) != 0 {
		t.Error("offered though no [[hardware]] says so")
	}
	_ = s.Unlock([]byte("pw"))
	a := &askAll{}
	if _, err := session(t, ext, cards, WithApprover(a)).Sign(list[0], []byte("data")); err == nil || !a.r.Held || a.r.KeyComment != "CN=Me" {
		t.Errorf("a card is not put to the approver: %v %+v", err, a.r)
	}
}

type askAll struct{ r SignRequest }

func (a *askAll) Approve(r SignRequest) error                 { a.r = r; return errors.New("no") }
func (a *askAll) Locked()                                     {}
func (a *askAll) Pending(uint64, time.Duration) ApprovalState { return ApprovalState{} }
func (a *askAll) Answer(ApprovalAnswer) error                 { return nil }
func (a *askAll) Grants() []Grant                             { return nil }
func (a *askAll) Revoke(string) bool                          { return true }

func TestTouchIsAnnounced(t *testing.T) {
	emulate(t)
	ext := keysAgent()
	k := skKey(t, ssh.KeyAlgoSKED25519)
	_ = ext.Add(sshagent.AddedKey{PrivateKey: k, Comment: "name"})
	hub := NewHub()
	if _, err := session(t, ext, WithHub(hub)).Sign(k.Public, []byte("data")); err != nil {
		t.Fatal(err)
	}
	page, _ := hub.Since(1, 0)
	if !page.Has(WatchTouch) || page.Resync {
		t.Fatalf("%+v", page)
	}
	for _, e := range page.Events {
		if e.Kind == WatchTouch && (e.KeyComment != "name" || !strings.HasPrefix(e.Detail, "Touch")) {
			t.Errorf("%+v", e)
		}
	}
}

// The plain protocol's way to add a security key's key, byte for byte: what
// the agent of another program is sent is what is taken from ssh-add.
func TestSecurityKeyOverThePlainProtocol(t *testing.T) {
	emulate(t)
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		for _, cert := range []bool{false, true} {
			k := skKey(t, typ)
			ext := keysAgent()
			socket := serveSocket(t, ext)
			s, err := Open(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			key := sshagent.AddedKey{Comment: "c", LifetimeSecs: 60, ConfirmBeforeUse: true}
			want := k.Public
			if cert {
				key.Certificate = hwCert(t, k.Public)
				want = key.Certificate
			}
			if err := s.addSK(key, k.SK); err != nil {
				t.Fatalf("%s cert=%v: %v", typ, cert, err)
			}
			list, _ := ext.List()
			if len(list) != 1 || string(list[0].Blob) != string(want.Marshal()) || list[0].Comment != "c" {
				t.Fatalf("%s cert=%v: %v", typ, cert, list)
			}
			if !ext.KeyPolicy(ssh.FingerprintSHA256(k.Public)).Confirm {
				t.Error("the confirm constraint was lost")
			}
		}
	}
}

func TestMalformedSecurityKeysAreRefused(t *testing.T) {
	emulate(t)
	k := skKey(t, ssh.KeyAlgoSKED25519)
	fields, _ := k.SK.MarshalFields()
	whole := append(append([]byte{msgAdd}, fields...), ssh.Marshal(struct{ S string }{"c"})...)
	for n := 1; n < len(whole); n++ {
		if _, ok, err := parseSKAdd(whole[:n]); ok && err == nil {
			t.Fatalf("%d of %d bytes were taken", n, len(whole))
		}
	}
	for _, tail := range [][]byte{{9}, {constrainLifetime, 0}, {constrainExtension, 0, 0, 0, 9}} {
		if _, ok, err := parseSKAdd(append(append([]byte{msgAddConstrained}, whole[1:]...), tail...)); !ok || err == nil {
			t.Errorf("constraint %v taken", tail)
		}
	}
}

var sockets atomic.Int32

func serveSocket(t *testing.T, ext sshagent.ExtendedAgent) string {
	t.Helper()
	// Not t.TempDir, whose paths are too long for a socket on macOS.
	dir, err := os.MkdirTemp("", "hw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "a.sock")
	if goruntime.GOOS == "windows" {
		socket = fmt.Sprintf(`\\.\pipe\sshush-test-%d-%d`, os.Getpid(), sockets.Add(1))
	}
	ready := make(chan struct{})
	ctx := t.Context()
	go func() { _ = ListenAndServe(ctx, socket, ext, WithReady(func() { close(ready) })) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent did not start")
	}
	return socket
}

// ssh-add itself adds the keys.
func TestSSHAdd(t *testing.T) {
	sshAdd, err := exec.LookPath("ssh-add")
	if goruntime.GOOS == "windows" {
		// Git's cannot open a named pipe.
		sshAdd = filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh-add.exe")
		_, err = os.Stat(sshAdd)
	}
	if err != nil {
		t.Skip("no ssh-add")
	}
	emulate(t)
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		k := skKey(t, typ)
		ext := keysAgent()
		socket := serveSocket(t, ext)
		path := filepath.Join(t.TempDir(), "id")
		block, _ := hw.MarshalPrivateKey(k, "by ssh-add")
		_ = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
		_ = os.WriteFile(path+"-cert.pub", ssh.MarshalAuthorizedKey(hwCert(t, k.Public)), 0o600)
		cmd := exec.Command(sshAdd, "-t", "100", path)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+socket)
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), "without provider") {
				t.Skip("this ssh-add was built without security keys") // macOS's
			}
			t.Fatalf("%s: ssh-add: %v\n%s", typ, err, out)
		}
		list, _ := ext.List()
		if len(list) != 2 || list[0].Comment != "by ssh-add" {
			t.Fatalf("%s: %v", typ, list)
		}
		for _, l := range list {
			if sig, err := ext.Sign(l, []byte("data")); err != nil || k.Public.Verify([]byte("data"), sig) != nil {
				t.Errorf("%s: sign: %v", l.Type(), err)
			}
		}
	}
}
