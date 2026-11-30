package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// muxPair is a client mux, and a server whose connections open gives.
func muxPair(t *testing.T, open Opener) *mux {
	t.Helper()
	a, b := net.Pipe()
	go func() { _ = ServeMux(b, Hello{Version: "windows"}, open) }()
	m, err := newMux(a, Hello{Version: "linux"}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.close)
	return m
}

// echo is an Opener whose connections send back what they are sent.
func echo(agent.Client) (io.ReadWriteCloser, error) {
	near, far := net.Pipe()
	go func() {
		_, _ = io.Copy(far, far)
		_ = far.Close()
	}()
	return near, nil
}

func TestMux_helloNamesTheVersion(t *testing.T) {
	if m := muxPair(t, echo); m.peer.Version != "windows" {
		t.Errorf("peer = %+v", m.peer)
	}
}

func TestMux_manyConnectionsAtOnce(t *testing.T) {
	m := muxPair(t, echo)
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			s, err := m.open(agent.Client{}, 5*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			// More than a window, so that it has to be given back.
			want := make([]byte, 2*muxWindow+123)
			_, _ = rand.Read(want)
			go func() { _, _ = s.Write(want) }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(s, got); err != nil {
				t.Error(err)
			} else if !bytes.Equal(got, want) {
				t.Error("what came back is not what was sent")
			}
		})
	}
	wg.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		n := len(m.streams)
		m.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections left after they were closed", n)
		}
		time.Sleep(time.Millisecond)
	}
}

// A connection nobody reads must not hold up another.
func TestMux_aSlowConnectionDoesNotHoldUpTheRest(t *testing.T) {
	m := muxPair(t, echo)
	slow, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = slow.Write(make([]byte, 16*muxWindow)) }()
	time.Sleep(50 * time.Millisecond)
	quick, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = quick.Write([]byte("hello")) }()
	done := make(chan error, 1)
	go func() {
		got := make([]byte, 5)
		_, err := io.ReadFull(quick, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held up")
	}
}

func TestMux_aRefusalSaysWhy(t *testing.T) {
	m := muxPair(t, func(agent.Client) (io.ReadWriteCloser, error) { return nil, errors.New("no agent is running") })
	_, err := m.open(agent.Client{}, 5*time.Second)
	if refused := refusedError(""); !errors.As(err, &refused) || err.Error() != "no agent is running" {
		t.Errorf("err = %v", err)
	}
	if m.isClosed() {
		t.Error("one refusal ended the whole mux")
	}
}

func TestMux_passesOnTheLastAnswerBeforeTheClose(t *testing.T) {
	m := muxPair(t, func(agent.Client) (io.ReadWriteCloser, error) {
		near, far := net.Pipe()
		go func() {
			_, _ = far.Write([]byte("an answer"))
			_ = far.Close()
		}()
		return near, nil
	})
	s, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(s); err != nil || string(got) != "an answer" {
		t.Errorf("read %q, %v", got, err)
	}
}

func TestMux_theOtherSideGoingEndsItsConnections(t *testing.T) {
	a, b := net.Pipe()
	go func() { _ = ServeMux(b, Hello{}, echo) }()
	m, err := newMux(a, Hello{}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if _, err := s.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read: %v", err)
	}
	if _, err := m.open(agent.Client{}, time.Second); !errors.Is(err, errMuxClosed) {
		t.Errorf("open: %v", err)
	}
}

// A relay that stops answering is given up on, whoever holds the pipe open.
func TestMux_openGivesUpOnASilentPeer(t *testing.T) {
	a, b := net.Pipe()
	go func() {
		_, _ = readFrame(b)
		_, _ = b.Write(appendFrame(nil, frame{kind: frameHello, payload: []byte("{}")}))
	}()
	m, err := newMux(a, Hello{}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.open(agent.Client{}, 50*time.Millisecond); !errors.Is(err, errMuxClosed) || !m.isClosed() {
		t.Errorf("open: %v, closed %v", err, m.isClosed())
	}
}

func TestMux_closesWhenIdleAndNotBefore(t *testing.T) {
	m := muxPair(t, echo)
	s, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m.closeWhenIdle(20 * time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	if m.isClosed() {
		t.Fatal("closed with a connection open")
	}
	_ = s.Close()
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stayed open")
	}
}

func TestMux_retireWaitsForTheLastConnection(t *testing.T) {
	m := muxPair(t, echo)
	s, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m.retire()
	select {
	case <-m.done:
		t.Fatal("closed with a connection open")
	case <-time.After(20 * time.Millisecond):
	}
	_ = s.Close()
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stayed open")
	}
}

// What a peer may not do ends the mux: it must not crash, hang or take memory.
func TestMux_aPeerThatBreaksTheRulesIsHungUpOn(t *testing.T) {
	big := make([]byte, muxMaxPayload)
	flood := func() (b []byte) {
		b = appendFrame(nil, frame{frameOpen, 1, []byte("{}")})
		for range muxWindow/muxMaxPayload + 2 {
			b = appendFrame(b, frame{frameData, 1, big})
		}
		return b
	}()
	for name, sent := range map[string][]byte{
		"another version":   {9, 4, 0, 0, 0, 1, 0, 0, 0, 0},
		"a huge frame":      {muxVersion, 4, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff},
		"the same ID twice": appendFrame(appendFrame(nil, frame{frameOpen, 1, []byte("{}")}), frame{frameOpen, 1, []byte("{}")}),
		"a bad client":      appendFrame(nil, frame{frameOpen, 1, []byte("nope")}),
		"a bad window":      appendFrame(nil, frame{frameWindow, 1, []byte{1}}),
		"too much data":     flood,
	} {
		a, b := net.Pipe()
		served := make(chan struct{})
		go func() {
			// Connections that nobody reads.
			_ = ServeMux(b, Hello{}, func(agent.Client) (io.ReadWriteCloser, error) {
				near, far := net.Pipe()
				t.Cleanup(func() { _ = far.Close() })
				return near, nil
			})
			close(served)
		}()
		go func() { _, _ = io.Copy(io.Discard, a) }()
		_, _ = a.Write(appendFrame(nil, frame{kind: frameHello, payload: []byte("{}")}))
		go func() { _, _ = a.Write(sent) }()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still served", name)
		}
		_ = a.Close()
	}
}

func TestMux_skipsFramesItDoesNotKnow(t *testing.T) {
	m := muxPair(t, echo)
	if err := m.send(frame{99, 7, []byte("from the future")}); err != nil {
		t.Fatal(err)
	}
	s, err := m.open(agent.Client{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
}

func FuzzReadFrame(f *testing.F) {
	f.Add(appendFrame(nil, frame{frameData, 1, []byte("hello")}))
	f.Add(appendFrame(nil, frame{frameHello, 0, []byte(`{"version":"1"}`)}))
	f.Add([]byte{1, 4, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		got, err := readFrame(r)
		if err != nil {
			return
		}
		used := b[:len(b)-r.Len()]
		if again := appendFrame(nil, got); !bytes.Equal(again, used) {
			t.Errorf("%x reads as %+v, which writes as %x", used, got, again)
		}
	})
}

// FuzzMux has the server side read whatever it is sent.
func FuzzMux(f *testing.F) {
	f.Add(appendFrame(appendFrame(nil, frame{frameOpen, 1, []byte("{}")}), frame{frameData, 1, []byte("x")}))
	f.Fuzz(func(t *testing.T, b []byte) {
		in := append(appendFrame(nil, frame{kind: frameHello, payload: []byte("{}")}), b...)
		_ = ServeMux(fuzzStream{bytes.NewReader(in)}, Hello{}, echo)
	})
}

type fuzzStream struct{ io.Reader }

func (fuzzStream) Write(p []byte) (int, error) { return len(p), nil }
func (fuzzStream) Close() error                { return nil }

// muxBridge is a bridge to a fake Windows that knows --mux, its agent and
// its socket.
func muxBridge(t *testing.T) (w *Windows, bridgeSocket string) {
	t.Helper()
	t.Setenv(fakeMuxEnv, "1")
	dir := socketDir(t)
	agentSocket := filepath.Join(dir, "agent.sock")
	keyring := sshagent.NewKeyring()
	serve(t, agentSocket, func(_ context.Context, conn net.Conn) { _ = sshagent.ServeAgent(keyring, conn) })
	w = fakeWindows(t, agentSocket)
	w.Transport = TransportMux
	w.StatusFile = filepath.Join(dir, "status.json")
	t.Cleanup(w.Close)
	bridgeSocket = filepath.Join(dir, "bridge.sock")
	serve(t, bridgeSocket, w.Serve)
	return w, bridgeSocket
}

func listOnce(t *testing.T, socket string) error {
	t.Helper()
	s, err := agent.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.List()
	return err
}

func TestServe_oneMuxCarriesEveryConnection(t *testing.T) {
	w, socket := muxBridge(t)
	relays := logFakeRuns(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := listOnce(t, socket); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := relays(); n != 1 {
		t.Errorf("relay processes for 20 connections: want 1, got %d", n)
	}
	s, err := ReadStatus(w.StatusFile)
	if err != nil || s.Transport != TransportMux || s.Windows != "fake" || s.PID != os.Getpid() {
		t.Errorf("status = %+v, %v", s, err)
	}
	w.Close()
	if _, err := os.Stat(w.StatusFile); !os.IsNotExist(err) {
		t.Errorf("the status file is still there: %v", err)
	}
}

// Killed, the relay takes its connections with it, and the next one gets
// another.
func TestServe_aKilledMuxIsStartedAgain(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv(fakePIDEnv, pidFile)
	_, socket := muxBridge(t)
	s, err := agent.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.List(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	failed := make(chan error, 1)
	go func() { _, err := s.List(); failed <- err }()
	select {
	case err := <-failed:
		if err == nil {
			t.Error("the connection outlived its relay")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection hangs")
	}
	if err := listOnce(t, socket); err != nil {
		t.Errorf("a connection after that: %v", err)
	}
}

// With no agent the mux stays, for when there is one, and no process of its
// own is started for each connection that finds none.
func TestServe_muxWithNoAgent(t *testing.T) {
	t.Setenv(fakeMuxEnv, "1")
	dir := socketDir(t)
	w := fakeWindows(t, filepath.Join(dir, "no-agent-here.sock"))
	t.Cleanup(w.Close)
	relays := logFakeRuns(t)
	socket := filepath.Join(dir, "bridge.sock")
	serve(t, socket, w.Serve)
	for range 3 {
		if listOnce(t, socket) == nil {
			t.Error("something answered")
		}
	}
	if n := relays(); n != 1 {
		t.Errorf("relay processes: want 1, got %d", n)
	}
}

// A Windows sshush from before --mux is used as it always was, and said to be
// old, once.
func TestServe_fallsBackToAProcessEach(t *testing.T) {
	dir := socketDir(t)
	agentSocket := filepath.Join(dir, "agent.sock")
	keyring := sshagent.NewKeyring()
	serve(t, agentSocket, func(_ context.Context, conn net.Conn) { _ = sshagent.ServeAgent(keyring, conn) })
	w := fakeWindows(t, agentSocket)
	var mu sync.Mutex
	var warned []string
	w.Warn = func(s string) { mu.Lock(); warned = append(warned, s); mu.Unlock() }
	w.StatusFile = filepath.Join(dir, "status.json")
	relays := logFakeRuns(t)
	socket := filepath.Join(dir, "bridge.sock")
	serve(t, socket, w.Serve)
	for range 3 {
		if err := listOnce(t, socket); err != nil {
			t.Error(err)
		}
	}
	if n := relays(); n != 3 {
		t.Errorf("relay processes: want 3, got %d", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(warned) != 1 || !strings.Contains(warned[0], "Update sshush on Windows") {
		t.Errorf("warned %q", warned)
	}
	if s, err := ReadStatus(w.StatusFile); err != nil || s.Transport != TransportExec {
		t.Errorf("status = %+v, %v", s, err)
	}
}

// The transport the user names is the only one tried.
func TestServe_muxOnlyDoesNotFallBack(t *testing.T) {
	dir := socketDir(t)
	agentSocket := filepath.Join(dir, "agent.sock")
	serve(t, agentSocket, func(_ context.Context, conn net.Conn) { _ = sshagent.ServeAgent(sshagent.NewKeyring(), conn) })
	w := fakeWindows(t, agentSocket)
	w.Transport = TransportMux
	relays := logFakeRuns(t)
	socket := filepath.Join(dir, "bridge.sock")
	serve(t, socket, w.Serve)
	if listOnce(t, socket) == nil || relays() != 0 {
		t.Error("it fell back")
	}
}

func TestServe_muxTellsTheAgentWhoTheClientIs(t *testing.T) {
	t.Setenv(fakeMuxEnv, "1")
	t.Setenv("WSL_DISTRO_NAME", "Ubuntu")
	log := audit.New(audit.Options{}, io.Discard)
	dir := socketDir(t)
	agentSocket := filepath.Join(dir, "agent.sock")
	serve(t, agentSocket, func(_ context.Context, conn net.Conn) {
		agent.ServeClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), conn, agent.ClientOf(conn), log)
	})
	w := fakeWindows(t, agentSocket)
	t.Cleanup(w.Close)
	socket := filepath.Join(dir, "bridge.sock")
	serve(t, socket, w.Serve)
	s, err := agent.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Lock([]byte("x")); err != nil {
		t.Fatal(err)
	}
	events := log.Since(0, 5*time.Second).Events
	if len(events) != 1 || events[0].Via != agent.ViaWSL || events[0].PID != uint32(os.Getpid()) || events[0].Remote != "Ubuntu" {
		t.Errorf("recorded %+v", events)
	}
}

func TestSkewAdvice(t *testing.T) {
	if got := SkewAdvice("1.0", "1.0", "x"); got != nil {
		t.Errorf("same version: %q", got)
	}
	got := strings.Join(SkewAdvice("1.0", "1.1", "sshush wsl setup Ubuntu"), "\n")
	for _, want := range []string{"1.0", "1.1", "sshush wsl setup Ubuntu", ReleasesURL} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not say %q", got, want)
		}
	}
}
