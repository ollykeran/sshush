package approval

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestDecide(t *testing.T) {
	local, forwarded := agent.Client{Via: agent.ViaPipe}, agent.Client{Via: agent.ViaForwarded}
	for _, tc := range []struct {
		name   string
		mode   string
		client agent.Client
		policy agent.KeyPolicy
		host   string
		want   Decision
	}{
		{"off", ModeOff, local, agent.KeyPolicy{}, "", Allow},
		{"new app", ModeNewApp, local, agent.KeyPolicy{}, "", Ask},
		{"every use", ModeEveryUse, local, agent.KeyPolicy{}, "", AskAlways},
		{"unknown mode", "what", local, agent.KeyPolicy{}, "", AskAlways},
		{"confirm, off", ModeOff, local, agent.KeyPolicy{Confirm: true}, "", AskAlways},
		{"confirm, new app", ModeNewApp, local, agent.KeyPolicy{Confirm: true}, "", AskAlways},
		{"forwarded, off", ModeOff, forwarded, agent.KeyPolicy{}, "", Allow},
		{"forward deny", ModeOff, forwarded, agent.KeyPolicy{Forward: "deny"}, "", Deny},
		{"forward deny, local", ModeOff, local, agent.KeyPolicy{Forward: "deny"}, "", Allow},
		{"forward ask", ModeOff, forwarded, agent.KeyPolicy{Forward: "ask"}, "", Ask},
		{"forward ask, every use", ModeEveryUse, forwarded, agent.KeyPolicy{Forward: "ask"}, "", AskAlways},
		{"forward allow, new app", ModeNewApp, forwarded, agent.KeyPolicy{Forward: "allow"}, "", Ask},
		{"host unknown", ModeOff, forwarded, agent.KeyPolicy{Hosts: []string{"a"}}, "", Deny},
		{"host other", ModeOff, forwarded, agent.KeyPolicy{Hosts: []string{"a"}}, "b", Deny},
		{"host listed", ModeOff, forwarded, agent.KeyPolicy{Hosts: []string{"a"}}, "a", Allow},
	} {
		got := Decide(tc.mode, agent.SignRequest{Client: tc.client, Policy: tc.policy, Host: tc.host})
		if got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

var app = agent.Client{Via: agent.ViaPipe, Exe: "/bin/git"}

func request(c agent.Client) agent.SignRequest {
	return agent.SignRequest{Client: c, KeyFP: "SHA256:k", Held: true}
}

// ask has b approve r, answers with a once r is pending, and returns how it went.
func ask(t *testing.T, b *Broker, r agent.SignRequest, a agent.ApprovalAnswer) (err, answerErr error) {
	t.Helper()
	p, done := start(t, b, r)
	a.ID = p.ID
	answerErr = b.Answer(a)
	return finish(t, done), answerErr
}

func start(t *testing.T, b *Broker, r agent.SignRequest) (agent.ApprovalRequest, chan error) {
	t.Helper()
	b.mu.Lock()
	b.lastHeard = time.Now().Add(time.Hour) // somebody listens
	before := len(b.pending)
	b.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- b.Approve(r) }()
	for range 500 {
		if s := b.Pending(0, 0); len(s.Pending) > before {
			return s.Pending[len(s.Pending)-1], done
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the request did not wait")
	return agent.ApprovalRequest{}, nil
}

func finish(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the request still waits")
		return nil
	}
}

func newBroker(mode string) *Broker {
	return New(Options{Mode: mode, Method: MethodClick, Remember: agent.ScopeUntilLock, Headless: HeadlessDeny})
}

func TestBroker_grants(t *testing.T) {
	b := newBroker(ModeNewApp)
	allow := agent.ApprovalAnswer{Allow: true, Scope: agent.ScopeOnce}
	if err, _ := ask(t, b, request(app), allow); err != nil || len(b.Grants()) != 0 {
		t.Fatalf("once: %v, grants %v", err, b.Grants())
	}
	if err, _ := ask(t, b, request(app), agent.ApprovalAnswer{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}
	if err, _ := ask(t, b, request(app), agent.ApprovalAnswer{Allow: true, Scope: agent.Scope15m}); err != nil {
		t.Fatal(err)
	}
	if err := b.Approve(request(app)); err != nil { // does not wait
		t.Fatalf("granted: %v", err)
	}
	// Not for another program, other parents, another way in or another key.
	others := []agent.SignRequest{
		request(agent.Client{Via: agent.ViaPipe, Exe: "/bin/evil"}),
		request(agent.Client{Via: agent.ViaPipe, Exe: "/bin/git", Parents: "/bin/node"}),
		request(agent.Client{Via: agent.ViaForwarded, Exe: "/bin/git", Remote: "h"}),
		{Client: app, KeyFP: "SHA256:other", Held: true},
		{Client: app, KeyFP: "SHA256:k", Held: true, Policy: agent.KeyPolicy{Confirm: true}},
	}
	for i, r := range others {
		if err, _ := ask(t, b, r, agent.ApprovalAnswer{}); !errors.Is(err, ErrDenied) {
			t.Errorf("other %d: %v", i, err)
		}
	}
	b.mu.Lock()
	b.grants[0].Expires = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if err, _ := ask(t, b, request(app), agent.ApprovalAnswer{Allow: true}); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if g := b.Grants(); len(g) != 1 || !g[0].Expires.IsZero() || !b.Revoke(g[0].ID) || b.Revoke(g[0].ID) || len(b.Grants()) != 0 {
		t.Errorf("grants %+v, then %+v", g, b.Grants())
	}
}

func TestBroker_allApps(t *testing.T) {
	b := newBroker(ModeNewApp)
	if err, _ := ask(t, b, request(app), agent.ApprovalAnswer{Allow: true, AllApps: true}); err != nil {
		t.Fatal(err)
	}
	if err := b.Approve(request(agent.Client{Via: agent.ViaPipe, Exe: "/bin/ssh"})); err != nil {
		t.Errorf("another program: %v", err)
	}
	forwarded := request(agent.Client{Via: agent.ViaForwarded, Exe: "/bin/ssh", Remote: "h"})
	if err, _ := ask(t, b, forwarded, agent.ApprovalAnswer{}); !errors.Is(err, ErrDenied) {
		t.Errorf("forwarded: %v", err)
	}
}

// What is not to be remembered is not, whatever the answer says.
func TestBroker_notCacheable(t *testing.T) {
	for name, tc := range map[string]struct {
		mode string
		r    agent.SignRequest
	}{
		"unknown program": {ModeNewApp, request(agent.Client{Via: agent.ViaPipe})},
		"unknown remote":  {ModeNewApp, request(agent.Client{Via: agent.ViaForwarded, Exe: "/bin/ssh"})},
		"every use":       {ModeEveryUse, request(app)},
		"confirm":         {ModeOff, agent.SignRequest{Client: app, KeyFP: "k", Held: true, Policy: agent.KeyPolicy{Confirm: true}}},
	} {
		b := newBroker(tc.mode)
		if err, _ := ask(t, b, tc.r, agent.ApprovalAnswer{Allow: true, AllApps: true}); err != nil || len(b.Grants()) != 0 {
			t.Errorf("%s: %v, grants %v", name, err, b.Grants())
		}
	}
}

func TestBroker_headless(t *testing.T) {
	confirm := request(app)
	confirm.Policy.Confirm = true
	b := newBroker(ModeNewApp)
	if err := b.Approve(request(app)); !errors.Is(err, ErrHeadless) {
		t.Errorf("deny: %v", err)
	}
	b.o.Headless = HeadlessAllow
	if err := b.Approve(request(app)); err != nil {
		t.Errorf("allow: %v", err)
	}
	if err := b.Approve(confirm); !errors.Is(err, ErrHeadless) {
		t.Errorf("allow, confirm: %v", err)
	}
	notHeld := request(app)
	notHeld.Held = false
	if err := b.Approve(notHeld); !errors.Is(err, ErrNotHeld) {
		t.Errorf("not held: %v", err)
	}
}

func TestBroker_timeoutLockAndFlood(t *testing.T) {
	b := newBroker(ModeNewApp)
	b.o.Timeout = 30 * time.Millisecond
	_, done := start(t, b, request(app))
	if err := finish(t, done); !errors.Is(err, ErrTimeout) {
		t.Errorf("timeout: %v", err)
	}
	b.o.Timeout = time.Minute
	var all []chan error
	for range maxPending {
		_, d := start(t, b, request(app))
		all = append(all, d)
	}
	if err := b.Approve(request(app)); !errors.Is(err, ErrTooMany) {
		t.Errorf("flood: %v", err)
	}
	b.Locked()
	for _, d := range all {
		if err := finish(t, d); !errors.Is(err, ErrLocked) {
			t.Errorf("locked: %v", err)
		}
	}
}

// Allowing one request for a while lets the same one that waits too go.
func TestBroker_grantReleasesOthers(t *testing.T) {
	b := newBroker(ModeNewApp)
	p, first := start(t, b, request(app))
	_, second := start(t, b, request(app))
	if err := b.Answer(agent.ApprovalAnswer{ID: p.ID, Allow: true}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(finish(t, first), finish(t, second)); err != nil {
		t.Error(err)
	}
}

func TestBroker_verify(t *testing.T) {
	b := newBroker(ModeNewApp)
	b.o.Method = MethodHello
	allow := agent.ApprovalAnswer{Allow: true}
	if err, answer := ask(t, b, request(app), allow); !errors.Is(err, ErrUnverified) || !errors.Is(answer, agent.ErrRefused) {
		t.Errorf("no verifier: %v, %v", err, answer)
	}
	b.o.Verify = func(string) error { return errors.New("cancelled") }
	if err, _ := ask(t, b, request(app), allow); !errors.Is(err, ErrUnverified) || len(b.Grants()) != 0 {
		t.Errorf("failed: %v", err)
	}
	// Locked while the user is being verified: that they then are is too late.
	b.o.Verify = func(string) error { b.Locked(); return nil }
	if err, answer := ask(t, b, request(app), allow); !errors.Is(err, ErrLocked) || !errors.Is(answer, agent.ErrIdentityNotFound) || len(b.Grants()) != 0 {
		t.Errorf("locked: %v, %v, %v", err, answer, b.Grants())
	}
	b.o.Verify = func(string) error { return nil }
	if err, _ := ask(t, b, request(app), allow); err != nil || len(b.Grants()) != 1 {
		t.Errorf("verified: %v", err)
	}
}

// The whole way: a client's sign waits, a front end sees it and answers over
// its own connection, and the sign returns.
func TestServeClient_asksFrontEnd(t *testing.T) {
	b := newBroker(ModeOff)
	ext := agent.NewKDFLockedKeyring(sshagent.NewKeyring().(sshagent.ExtendedAgent))
	connect := func(c agent.Client) sshagent.ExtendedAgent {
		near, far := net.Pipe()
		t.Cleanup(func() { near.Close() })
		go agent.ServeClient(ext, far, c, nil, agent.WithApprover(b))
		return sshagent.NewClient(near)
	}
	op := func(a sshagent.ExtendedAgent, op byte, payload string) error {
		resp, err := a.Extension(agent.ExtensionOp, agent.EncodeOpRequest(op, []byte(payload)))
		if err != nil {
			return err
		}
		_, err = agent.DecodeOpResponse(resp)
		return err
	}
	client := connect(app)
	front := connect(agent.Client{Via: agent.ViaPipe, Exe: "/bin/sshush"})

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	pub := signer.PublicKey()
	if err := client.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "work", ConfirmBeforeUse: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(pub, []byte("x")); err == nil {
		t.Error("signed with nobody listening")
	}
	for _, o := range []byte{agent.OpApprovals, agent.OpApprove, agent.OpGrants, agent.OpRevokeGrants, agent.OpKeyPolicies, agent.OpSetKeyPolicy} {
		if err := op(client, o, "{}"); !errors.Is(err, agent.ErrRefused) {
			t.Errorf("op %d from another program: %v", o, err)
		}
	}
	for _, allow := range []string{"true", "false"} {
		b.mu.Lock()
		b.lastHeard = time.Now()
		b.mu.Unlock()
		var wg sync.WaitGroup
		var err error
		wg.Go(func() { _, err = client.Sign(pub, []byte("x")) })
		var s agent.ApprovalState
		for range 500 {
			if s = b.Pending(0, 0); len(s.Pending) == 1 {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if len(s.Pending) != 1 || s.Pending[0].KeyComment != "work" || s.Pending[0].Cacheable {
			t.Fatalf("pending: %+v", s.Pending)
		}
		if e := op(front, agent.OpApprove, `{"id":"`+s.Pending[0].ID+`","allow":`+allow+`}`); e != nil {
			t.Fatal(e)
		}
		wg.Wait()
		if (err == nil) != (allow == "true") {
			t.Errorf("allow %s: sign: %v", allow, err)
		}
	}
	// A lock reaches the broker by either way there is to lock.
	b.remember(&pending{key: "k"}, agent.ApprovalAnswer{Scope: agent.ScopeUntilLock})
	if err := op(front, agent.OpLock, "pw"); err != nil || len(b.Grants()) != 0 {
		t.Errorf("after lock: %v, %v", err, b.Grants())
	}
}

func TestBroker_listenMakesAFrontEnd(t *testing.T) {
	changes := make(chan struct{}, 10)
	b := New(Options{Mode: ModeEveryUse, Remember: agent.ScopeOnce, Timeout: 5 * time.Second, Changed: func() { changes <- struct{}{} }})
	r := agent.SignRequest{Client: agent.Client{Via: agent.ViaUnix, Exe: "/bin/ssh"}, KeyFP: "SHA256:a", Held: true}
	if err := b.Approve(r); !errors.Is(err, ErrHeadless) {
		t.Fatalf("with nobody listening: %v", err)
	}
	done := b.Listen()
	defer done()
	got := make(chan error, 1)
	go func() { got <- b.Approve(r) }()
	<-changes
	pending := b.Pending(0, 0).Pending
	if len(pending) != 1 {
		t.Fatalf("%d requests wait", len(pending))
	}
	if err := b.Answer(agent.ApprovalAnswer{ID: pending[0].ID, Allow: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Error(err)
	}
}

func TestDecide_touch(t *testing.T) {
	local, forwarded := agent.Client{Via: agent.ViaPipe}, agent.Client{Via: agent.ViaForwarded}
	for _, tc := range []struct {
		mode   string
		client agent.Client
		policy agent.KeyPolicy
		want   Decision
	}{
		{ModeEveryUse, local, agent.KeyPolicy{}, Allow},
		{ModeNewApp, local, agent.KeyPolicy{}, Allow},
		{ModeEveryUse, local, agent.KeyPolicy{Confirm: true}, AskAlways},
		{ModeEveryUse, forwarded, agent.KeyPolicy{}, AskAlways},
		{ModeNewApp, forwarded, agent.KeyPolicy{}, Ask},
		{ModeOff, forwarded, agent.KeyPolicy{Forward: agent.ForwardDeny}, Deny},
	} {
		if got := Decide(tc.mode, agent.SignRequest{Client: tc.client, Policy: tc.policy, Touch: true}); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
	// Only where it was asked for.
	b := New(Options{Mode: ModeEveryUse})
	if b.Approve(agent.SignRequest{Client: local, Held: true, Touch: true}) == nil {
		t.Error("allowed without skip_touch")
	}
	b = New(Options{Mode: ModeEveryUse, SkipTouch: true})
	if err := b.Approve(agent.SignRequest{Client: local, Held: true, Touch: true}); err != nil {
		t.Errorf("with skip_touch: %v", err)
	}
}

// A program that could not be opened is known by its file name alone, which
// anything can have: nothing is remembered for it.
func TestGrantKeyNeedsAPath(t *testing.T) {
	if k := grantKey(agent.Client{Via: agent.ViaPipe, Exe: "ssh.exe"}); k != "" {
		t.Errorf("a file name alone has a grant key: %q", k)
	}
	for _, exe := range []string{`C:\Windows\System32\OpenSSH\ssh.exe`, "/usr/bin/ssh"} {
		if grantKey(agent.Client{Via: agent.ViaPipe, Exe: exe}) == "" {
			t.Errorf("%s has no grant key", exe)
		}
	}
}
