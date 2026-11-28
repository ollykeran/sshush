package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

type memorySink struct {
	mu     sync.Mutex
	events []Event
}

func (s *memorySink) Record(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
}

func (s *memorySink) Since(uint64, time.Duration) EventPage {
	return EventPage{Run: "r", Events: []Event{}}
}

func (s *memorySink) SetLevel(level string, by Event) bool {
	if level != "debug" {
		return false
	}
	s.Record(by)
	return true
}

func (s *memorySink) last(t *testing.T) Event {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		t.Fatal("nothing recorded")
	}
	return s.events[len(s.events)-1]
}

func testSigner(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, signer
}

func TestWithClient_recordsEachRequest(t *testing.T) {
	priv, signer := testSigner(t)
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	sink := &memorySink{}
	client := Client{Via: ViaPipe, PID: 42, Exe: `C:\Git\git.exe`}
	a := WithClient(NewKDFLockedKeyring(sshagent.NewKeyring().(sshagent.ExtendedAgent)), client, sink)

	op := func(op byte, payload string) error {
		resp, err := a.Extension(ExtensionOp, EncodeOpRequest(op, []byte(payload)))
		if err != nil {
			return err
		}
		_, err = DecodeOpResponse(resp)
		return err
	}
	steps := []struct {
		do     func() error
		op     string
		fails  bool
		level  EventLevel
		key    bool
		detail string
	}{
		{func() error { return a.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "work"}) }, EventAdd, false, LevelInfo, true, ""},
		{func() error { _, err := a.List(); return err }, EventList, false, LevelList, false, ""},
		{func() error { _, err := a.Sign(signer.PublicKey(), []byte("data")); return err }, EventSign, false, LevelInfo, true, ""},
		{func() error { return a.Lock([]byte("pw")) }, EventLock, false, LevelInfo, false, ""},
		{func() error { return a.Unlock([]byte("wrong")) }, EventUnlock, true, LevelInfo, false, ""},
		{func() error { return op(OpUnlock, "wrong") }, EventUnlock, true, LevelInfo, false, ""},
		{func() error { return op(OpUnlock, "pw") }, EventUnlock, false, LevelInfo, false, ""},
		{func() error { return op(OpLock, "pw") }, EventLock, false, LevelInfo, false, ""},
		{func() error { return a.Unlock([]byte("pw")) }, EventUnlock, false, LevelInfo, false, ""},
		{func() error { return op(OpPendingKeys, "") }, EventExtension, false, LevelDebug, false, "pending-keys"},
		{func() error { _, err := a.Extension("what@example.com", nil); return err }, EventExtension, true, LevelDebug, false, "what@example.com"},
		{func() error { return a.Remove(signer.PublicKey()) }, EventRemove, false, LevelInfo, true, ""},
		{func() error { _, err := a.Sign(signer.PublicKey(), nil); return err }, EventSign, true, LevelInfo, false, ""},
		{a.RemoveAll, EventRemoveAll, false, LevelInfo, false, ""},
	}
	for i, s := range steps {
		err := s.do()
		if (err != nil) != s.fails {
			t.Fatalf("step %d, %s: err = %v", i, s.op, err)
		}
		e := sink.last(t)
		if len(sink.events) != i+1 || e.Op != s.op || e.Level != s.level || e.Detail != s.detail || e.Client != client {
			t.Errorf("step %d: recorded %+v (%d events), want %s", i, e, len(sink.events), s.op)
		}
		if failed := e.Result == ResultFailed; failed != s.fails || (e.Err != "") != s.fails {
			t.Errorf("step %d, %s: result %s %q", i, s.op, e.Result, e.Err)
		}
		if s.key && (e.KeyFP != fp || e.KeyComment != "work") {
			t.Errorf("step %d, %s: key %q %q", i, s.op, e.KeyFP, e.KeyComment)
		}
	}
}

// Nothing that was signed, no signature, passphrase or private key may be in
// any event, however it is encoded.
func TestWithClient_recordsNoSecrets(t *testing.T) {
	priv, signer := testSigner(t)
	sink := &memorySink{}
	a := WithClient(NewKDFLockedKeyring(sshagent.NewKeyring().(sshagent.ExtendedAgent)), Client{Via: ViaPipe}, sink)
	data := []byte("the-data-that-was-signed-0123456789")
	passphrase := []byte("correct-horse-battery-staple")

	_ = a.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "k"})
	sig, err := a.SignWithFlags(signer.PublicKey(), data, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Lock(passphrase)
	_, _ = a.Sign(signer.PublicKey(), data)
	_ = a.Unlock(append(passphrase, 'x'))
	_ = a.Unlock(passphrase)
	for op := byte(1); op < 40; op++ {
		_, _ = a.Extension(ExtensionOp, EncodeOpRequest(op, append(append([]byte{}, passphrase...), data...)))
	}
	_, _ = a.Extension("other@example.com", data)
	_, _ = a.Extension(extensionSessionBind, data)

	var all bytes.Buffer
	if err := json.NewEncoder(&all).Encode(sink.events); err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(all.String())
	for name, secret := range map[string][]byte{"data": data, "passphrase": passphrase, "signature": sig.Blob, "private key": priv.Seed()} {
		for _, enc := range []string{string(secret), hex.EncodeToString(secret), base64.RawStdEncoding.EncodeToString(secret[:len(secret)/3*3])} {
			if strings.Contains(text, strings.ToLower(enc)) {
				t.Errorf("the %s is in the events: %s", name, text)
			}
		}
	}
}

func TestWithClient_trayPollingIsNotRecorded(t *testing.T) {
	sink := &memorySink{}
	a := WithClient(NewKDFLockedKeyring(sshagent.NewKeyring().(sshagent.ExtendedAgent)), Client{Via: ViaPipe, Exe: `C:\x\sshush-tray.exe`}, sink)
	_, _ = a.List()
	_, _ = a.Extension(ExtensionOp, EncodeOpRequest(OpVaultLocked, nil))
	if len(sink.events) != 0 {
		t.Fatalf("recorded %+v", sink.events)
	}
	_ = a.Lock([]byte("x"))
	if len(sink.events) != 1 {
		t.Fatal("what the tray changes is not recorded")
	}
}

func askEvents(a sshagent.ExtendedAgent) error {
	resp, err := a.Extension(ExtensionOp, EncodeOpRequest(OpEvents, encodeEventsRequest(0, 0)))
	if err != nil {
		return err
	}
	_, err = DecodeOpResponse(resp)
	return err
}

func TestOpEvents_onlyForSSHush(t *testing.T) {
	for _, tc := range []struct {
		c    Client
		want error
	}{
		{Client{Via: ViaPipe, Exe: `C:\Tools\sshush.exe`}, nil},
		{Client{Via: ViaUnix, Exe: "/usr/bin/sshush"}, nil},
		{Client{Via: ViaWSL, Exe: "/usr/local/bin/sshush"}, nil},
		{Client{Via: ViaPipe, Exe: `C:\Windows\System32\OpenSSH\ssh.exe`}, ErrRefused},
		{Client{Via: ViaPipe, Exe: `C:\sshush\ssh.exe`}, ErrRefused},
		{Client{Via: ViaWSL, Exe: "/usr/bin/ssh"}, ErrRefused},
		{Client{Via: ViaWSL}, ErrRefused},
		{Client{Via: ViaPipe}, ErrRefused},
		{Client{Via: ViaPageant, Exe: `C:\Tools\sshush.exe`}, ErrRefused},
		{Client{Via: ViaForwarded, Exe: `C:\Tools\sshush.exe`}, ErrRefused},
	} {
		a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), tc.c, &memorySink{})
		if err := askEvents(a); !errors.Is(err, tc.want) {
			t.Errorf("%+v: err = %v, want %v", tc.c, err, tc.want)
		}
	}
}

func TestOpSetLogLevel_onlyForSSHush(t *testing.T) {
	set := func(c Client, level string) (*memorySink, error) {
		sink := &memorySink{}
		a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), c, sink)
		resp, err := a.Extension(ExtensionOp, EncodeOpRequest(OpSetLogLevel, []byte(level)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeOpResponse(resp)
		return sink, err
	}
	tray := Client{Via: ViaPipe, Exe: `C:\x\sshush-tray.exe`}
	if sink, err := set(tray, "debug"); err != nil || sink.last(t).Op != EventLogLevel || sink.last(t).Client != tray {
		t.Errorf("from the tray: %v", err)
	}
	if _, err := set(tray, "loud"); !errors.Is(err, ErrBadRequest) {
		t.Errorf("no such level: %v", err)
	}
	for _, c := range []Client{{Via: ViaPipe, Exe: `C:\x\ssh.exe`}, {Via: ViaForwarded, Exe: "sshush"}, {Via: ViaWSL}, {Via: ViaPipe}} {
		sink, err := set(c, "debug")
		if !errors.Is(err, ErrRefused) || sink.last(t).Result != ResultFailed {
			t.Errorf("%+v: %v, %+v", c, err, sink.events)
		}
	}
}

func bindRequest(t *testing.T, host ssh.Signer, sign []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := host.Sign(rand.Reader, sign)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		Key, ID, Sig []byte
		Forwarding   bool
	}{host.PublicKey().Marshal(), []byte("session"), ssh.Marshal(sig), forwarding})
}

func TestSessionBind(t *testing.T) {
	_, host := testSigner(t)
	fp := ssh.FingerprintSHA256(host.PublicKey())
	_, signer := testSigner(t)
	sink := &memorySink{}
	a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), Client{Via: ViaPipe, Exe: "sshush"}, sink)

	_, _ = a.Extension(extensionSessionBind, bindRequest(t, host, []byte("forged"), false))
	_, _ = a.Sign(signer.PublicKey(), nil)
	if e := sink.last(t); e.Host != "" {
		t.Errorf("a host its key did not sign for was recorded: %+v", e)
	}
	_, _ = a.Extension(extensionSessionBind, bindRequest(t, host, []byte("session"), false))
	_, _ = a.Sign(signer.PublicKey(), nil)
	if e := sink.last(t); e.Host != fp || e.Via != ViaPipe {
		t.Errorf("bound: %+v", e)
	}
	_, _ = a.Extension(extensionSessionBind, bindRequest(t, host, []byte("session"), true))
	_, _ = a.Extension(extensionSessionBind, bindRequest(t, host, []byte("session"), false))
	_, _ = a.Sign(signer.PublicKey(), nil)
	if e := sink.last(t); e.Via != ViaForwarded || e.Remote != fp {
		t.Errorf("forwarded: %+v", e)
	}
	if err := askEvents(a); !errors.Is(err, ErrRefused) {
		t.Errorf("a forwarded agent gave its log: %v", err)
	}
}

func TestClientInfo_onlyFirstAndOnlyFromSSHush(t *testing.T) {
	told := Client{Via: ViaPipe, PID: 7, Exe: "/usr/bin/git", Remote: "Ubuntu"}
	info, _ := json.Marshal(told)
	req := EncodeOpRequest(OpClientInfo, info)
	_, signer := testSigner(t)

	try := func(c Client, before func(sshagent.ExtendedAgent)) Client {
		sink := &memorySink{}
		a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), c, sink)
		if before != nil {
			before(a)
		}
		_, _ = a.Extension(ExtensionOp, req)
		_, _ = a.Sign(signer.PublicKey(), nil)
		return sink.last(t).Client
	}
	relay := Client{Via: ViaPipe, PID: 1, Exe: `C:\x\sshush.exe`}
	want := told
	want.Via = ViaWSL
	if got := try(relay, nil); got != want {
		t.Errorf("from the relay: %+v", got)
	}
	if got := try(relay, func(a sshagent.ExtendedAgent) { _, _ = a.List() }); got != relay {
		t.Errorf("after another request: %+v", got)
	}
	if got := try(relay, func(a sshagent.ExtendedAgent) { _, _ = a.Extension("x", nil) }); got != relay {
		t.Errorf("after an extension: %+v", got)
	}
	ssh := Client{Via: ViaPipe, Exe: `C:\x\ssh.exe`}
	if got := try(ssh, nil); got != ssh {
		t.Errorf("from ssh: %+v", got)
	}
	// Twice: the second is not the first request.
	if got := try(relay, func(a sshagent.ExtendedAgent) {
		_, _ = a.Extension(ExtensionOp, EncodeOpRequest(OpClientInfo, []byte(`{"exe":"/usr/bin/ssh"}`)))
	}); got.Exe != "/usr/bin/ssh" {
		t.Errorf("a second announcement was believed: %+v", got)
	}
}

// An agent that does not know the request, and one that is not sshush at all,
// are both fine to announce to, and leave the connection usable.
func TestAnnounceClient_leavesTheStreamWhole(t *testing.T) {
	for name, ext := range map[string]sshagent.ExtendedAgent{
		"plain":   sshagent.NewKeyring().(sshagent.ExtendedAgent),
		"keys":    NewKDFLockedKeyring(sshagent.NewKeyring().(sshagent.ExtendedAgent)),
		"logging": WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), Client{Via: ViaPipe, Exe: "sshush"}, &memorySink{}),
	} {
		near, far := net.Pipe()
		go func() { _ = sshagent.ServeAgent(ext, far) }()
		if err := AnnounceClient(near, Client{Via: ViaWSL, Exe: "/usr/bin/git"}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := sshagent.NewClient(near).List(); err != nil {
			t.Errorf("%s: list after: %v", name, err)
		}
		_ = near.Close()
	}
}

func TestDecodeEventsRequest(t *testing.T) {
	since, wait, err := decodeEventsRequest(encodeEventsRequest(9, time.Hour))
	if err != nil || since != 9 || wait != MaxEventWait {
		t.Errorf("got %d, %v, %v", since, wait, err)
	}
	if _, _, err := decodeEventsRequest([]byte{1}); err == nil {
		t.Error("a short request was taken")
	}
}
