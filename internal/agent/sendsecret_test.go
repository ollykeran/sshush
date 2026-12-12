package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"io"
	"net"
	"testing"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// captured answers one request on a pipe with reply, and hands over the
// request.
func captured(t *testing.T, reply []byte) (net.Conn, <-chan []byte) {
	t.Helper()
	near, far := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		defer far.Close()
		var size [4]byte
		if _, err := io.ReadFull(far, size[:]); err != nil {
			got <- nil
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(size[:]))
		_, _ = io.ReadFull(far, req)
		got <- req
		_, _ = far.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(reply))), reply...))
	}()
	t.Cleanup(func() { near.Close() })
	return near, got
}

// sentByXCrypto is the request x/crypto's own client sends for do.
func sentByXCrypto(t *testing.T, reply []byte, do func(sshagent.ExtendedAgent) error) []byte {
	t.Helper()
	conn, got := captured(t, reply)
	_ = do(sshagent.NewClient(struct{ io.ReadWriter }{conn})) // not a Closer: no pipelining
	return <-got
}

// sentBySession is the request a Session sends, over a connection of its own,
// for do.
func sentBySession(t *testing.T, reply []byte, do func(*Session) error) []byte {
	t.Helper()
	conn, got := captured(t, reply)
	s := &Session{redial: func() (net.Conn, error) { return conn, nil }}
	if err := do(s); err != nil {
		t.Fatalf("session: %v", err)
	}
	return <-got
}

// TestSecretRequestsAreXCryptos: a request sent from secure memory is, byte
// for byte, the one x/crypto's client would have sent.
func TestSecretRequestsAreXCryptos(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKeys := map[string]*ecdsa.PrivateKey{}
	for name, c := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		if ecKeys[name], err = ecdsa.GenerateKey(c, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"rsa": rsaKey, "ed25519": edKey, "*ed25519": &edKey}
	for name, k := range ecKeys {
		keys[name] = k
	}
	success := []byte{msgSuccess}
	for name, k := range keys {
		signer, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, KeyId: "id", ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, signer); err != nil {
			t.Fatal(err)
		}
		for _, added := range []sshagent.AddedKey{
			{PrivateKey: k, Comment: "plain"},
			{PrivateKey: k, Comment: "constrained", LifetimeSecs: 60, ConfirmBeforeUse: true,
				ConstraintExtensions: []sshagent.ConstraintExtension{{ExtensionName: "x@example.com", ExtensionDetails: []byte("d")}}},
			{PrivateKey: k, Comment: "cert", Certificate: cert},
			{PrivateKey: k, Comment: "cert, confirm", Certificate: cert, ConfirmBeforeUse: true},
		} {
			want := sentByXCrypto(t, success, func(a sshagent.ExtendedAgent) error { return a.Add(added) })
			got := sentBySession(t, success, func(s *Session) error { return s.Add(added) })
			if !bytes.Equal(got, want) {
				t.Errorf("%s, %s:\n got %x\nwant %x", name, added.Comment, got, want)
			}
		}
	}

	pass := []byte("passphrase")
	if got, want := sentBySession(t, success, func(s *Session) error { return s.lockSecret(msgLock, pass) }),
		sentByXCrypto(t, success, func(a sshagent.ExtendedAgent) error { return a.Lock(pass) }); !bytes.Equal(got, want) {
		t.Errorf("lock:\n got %x\nwant %x", got, want)
	}
	ok := EncodeOpResponse(StatusOK, nil)
	got := sentBySession(t, ok, func(s *Session) error { _, err := s.Op(OpUnlock, pass); return err })
	want := sentByXCrypto(t, ok, func(a sshagent.ExtendedAgent) error {
		_, err := a.Extension(ExtensionOp, EncodeOpRequest(OpUnlock, pass))
		return err
	})
	if !bytes.Equal(got, want) {
		t.Errorf("unlock op:\n got %x\nwant %x", got, want)
	}
}

// TestSecretOpReplies: the replies to an op sent from secure memory mean
// what they do through x/crypto's client.
func TestSecretOpReplies(t *testing.T) {
	for _, tc := range []struct {
		reply []byte
		want  error
	}{
		{EncodeOpResponse(StatusWrongPassphrase, nil), ErrWrongPassphrase},
		{[]byte{msgFailure}, ErrOpUnsupported},
	} {
		conn, _ := captured(t, tc.reply)
		s := &Session{redial: func() (net.Conn, error) { return conn, nil }}
		if _, err := s.Op(OpUnlock, []byte("p")); err != tc.want {
			t.Errorf("reply %x: got %v, want %v", tc.reply, err, tc.want)
		}
	}
	conn, _ := captured(t, []byte{msgExtensionFailure})
	s := &Session{redial: func() (net.Conn, error) { return conn, nil }}
	if _, err := s.Op(OpUnlock, []byte("p")); err == nil {
		t.Error("extension failure: want an error")
	}
}

// lockKeeper keeps the passphrase it is locked with, as x/crypto's keyring does.
type lockKeeper struct {
	sshagent.ExtendedAgent
	kept []byte
}

func (l *lockKeeper) Lock(passphrase []byte) error { l.kept = passphrase; return nil }

// TestLockPassphraseOutlivesItsRequest: an agent that keeps the passphrase it
// is locked with is not left holding the request's freed memory.
func TestLockPassphraseOutlivesItsRequest(t *testing.T) {
	keeper := &lockKeeper{ExtendedAgent: sshagent.NewKeyring().(sshagent.ExtendedAgent)}
	near, far := net.Pipe()
	defer near.Close()
	go ServeClient(keeper, far, Client{Via: ViaPipe}, nil)
	client := sshagent.NewClient(near)
	if err := client.Lock([]byte("correct horse")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.List(); err != nil { // the lock request is freed by now
		t.Fatal(err)
	}
	if string(keeper.kept) != "correct horse" {
		t.Errorf("the agent was left with %q", keeper.kept)
	}
}
