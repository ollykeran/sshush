package audit

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secfile"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func event(op string) agent.Event {
	return agent.Event{Time: time.Now(), Op: op, Client: agent.Client{Via: agent.ViaPipe}, Result: agent.ResultOK}
}

func TestRing_keepsTheLatest(t *testing.T) {
	l := New(Options{}, os.Stderr)
	for i := range ringSize + 7 {
		e := event(agent.EventSign)
		e.KeyComment = fmt.Sprint(i)
		l.Record(e)
	}
	page := l.Since(0, 0)
	if len(page.Events) != ringSize || page.Last != ringSize+7 || page.Events[0].KeyComment != "7" || page.Events[ringSize-1].Seq != page.Last {
		t.Fatalf("%d events, last %d, first %+v", len(page.Events), page.Last, page.Events[0])
	}
	if got := l.Since(page.Last-2, 0).Events; len(got) != 2 {
		t.Errorf("after all but two: %d", len(got))
	}
	if got := l.Since(page.Last+100, 0).Events; len(got) != ringSize {
		t.Errorf("a number from another run gave %d events, want all", len(got))
	}
}

func TestSince_waits(t *testing.T) {
	l := New(Options{}, os.Stderr)
	if got := l.Since(0, 20*time.Millisecond); len(got.Events) != 0 {
		t.Fatalf("got %+v", got)
	}
	go func() { time.Sleep(20 * time.Millisecond); l.Record(event(agent.EventSign)) }()
	if got := l.Since(0, 10*time.Second); len(got.Events) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestLevels(t *testing.T) {
	for _, tc := range []struct {
		o    Options
		want int
	}{{Options{Level: LevelInfo}, 1}, {Options{}, 1}, {Options{Level: LevelInfo, ListRequests: true}, 2}, {Options{Level: LevelDebug}, 3}} {
		l := New(tc.o, os.Stderr)
		for _, level := range []agent.EventLevel{agent.LevelInfo, agent.LevelList, agent.LevelDebug} {
			e := event("x")
			e.Level = level
			l.Record(e)
		}
		if got := len(l.Since(0, 0).Events); got != tc.want {
			t.Errorf("%+v kept %d, want %d", tc.o, got, tc.want)
		}
	}
}

func TestSetLevel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	l := New(Options{Level: LevelOff, File: path}, os.Stderr)
	defer l.Close()
	l.Record(event(agent.EventSign))
	if page := l.Since(0, 0); len(page.Events) != 0 || page.Level != LevelOff {
		t.Fatalf("off kept %+v", page)
	}
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		t.Error("off made a file")
	}
	debug := event(agent.EventOpen)
	debug.Level = agent.LevelDebug
	for _, step := range []struct {
		level string
		want  int // of the change, a signature and a debug event
	}{{LevelInfo, 2}, {LevelDebug, 3}, {LevelList, 2}, {LevelOff, 1}} {
		before := l.Since(0, 0).Last
		if !l.SetLevel(step.level, event(agent.EventLogLevel)) {
			t.Fatal(step.level)
		}
		l.Record(event(agent.EventSign))
		l.Record(debug)
		page := l.Since(before, 0)
		if len(page.Events) != step.want || page.Level != step.level || page.Events[0].Op != agent.EventLogLevel {
			t.Errorf("%s: %+v", step.level, page)
		}
	}
	if l.SetLevel("loud", event(agent.EventLogLevel)) {
		t.Error("took a level there is not")
	}
	n := 0
	if err := ReadFile(path, func(agent.Event) { n++ }); err != nil || n != 8 {
		t.Errorf("the file has %d events, %v", n, err)
	}
}

func TestFile_rotatesAndStaysPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	r, err := openRotating(path, 600, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	for i := range 30 {
		e := event(agent.EventSign)
		e.Seq = uint64(i + 1)
		if err := r.append(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{path, backup(path, 1), backup(path, 2)} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > 600 {
			t.Errorf("%s is %d bytes", p, info.Size())
		}
		if private, err := secfile.IsPrivate(p); err != nil || !private {
			t.Errorf("%s: private = %v, %v", p, private, err)
		}
	}
	if _, err := os.Stat(backup(path, 3)); err == nil {
		t.Error("more files kept than asked for")
	}
	var seqs []uint64
	if err := ReadFile(path, func(e agent.Event) { seqs = append(seqs, e.Seq) }); err != nil {
		t.Fatal(err)
	}
	for i, s := range seqs {
		if s != seqs[0]+uint64(i) {
			t.Fatalf("read out of order: %v", seqs)
		}
	}
	if seqs[len(seqs)-1] != 30 {
		t.Errorf("the last event is missing: %v", seqs)
	}
}

func TestFile_restrictsOneThatIsThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	if err := os.WriteFile(path, []byte("not json\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	l := New(Options{File: path}, os.Stderr)
	defer l.Close()
	l.Record(event(agent.EventLock))
	if private, err := secfile.IsPrivate(path); err != nil || !private {
		t.Errorf("private = %v, %v", private, err)
	}
	n := 0
	if err := ReadFile(path, func(agent.Event) { n++ }); err != nil || n != 1 {
		t.Errorf("read %d events, %v", n, err)
	}
}

// A file that cannot be opened costs the file, not the log or the agent.
func TestNew_unwritableFile(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	l := New(Options{File: filepath.Join(blocker, "agent.log")}, &warn)
	l.Record(event(agent.EventSign))
	if len(l.Since(0, 0).Events) != 1 || warn.Len() == 0 {
		t.Errorf("warned %q", warn.String())
	}
}

func TestLine_cannotDriveTheTerminal(t *testing.T) {
	e := event(agent.EventSign)
	e.KeyComment, e.Exe, e.Err = "a\x1b[2Jb", "/bin/x\ny", "e\x07"
	if line := Line(e); strings.ContainsAny(line, "\x1b\n\x07") {
		t.Errorf("line %q", line)
	}
	e.Via, e.Exe, e.Remote = agent.ViaWSL, "/usr/bin/git", "Ubuntu"
	if got := App(e); got != "git (Ubuntu · WSL)" {
		t.Errorf("App = %q", got)
	}
}

// serve runs an agent that keeps l at a fresh socket.
func serve(t *testing.T, l *Log) string {
	t.Helper()
	base := ""
	if runtime.GOOS != "windows" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "sshush-audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	path, ready := filepath.Join(dir, "a.sock"), make(chan struct{})
	go func() {
		_ = agent.ListenAndHandle(ctx, path, func(conn net.Conn) {
			agent.ServeClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), conn, agent.ClientOf(conn), l)
		}, agent.WithReady(func() { close(ready) }))
	}()
	<-ready
	return path
}

// Over a real socket: the peer is identified as this test, whose events the
// follower gets, the ones there were and the ones that come.
func TestFollow(t *testing.T) {
	l := New(Options{}, os.Stderr)
	l.Record(event(agent.EventLock))
	path := serve(t, l)
	got := make(chan agent.Event, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, func() string { return path }, "", 0, func(p agent.EventPage) {
			for _, e := range p.Events {
				got <- e
			}
		})
	}()
	next := func() agent.Event {
		for {
			select {
			case e := <-got:
				// Lock goes over a connection of its own, whose end is recorded
				// (at debug) whenever the agent comes to see it.
				if e.Op != agent.EventClose {
					return e
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no event")
				return agent.Event{}
			}
		}
	}
	if e := next(); e.Op != agent.EventLock {
		t.Fatalf("first %+v", e)
	}
	s, err := agent.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.Lock([]byte("x"))
	e := next()
	if e.Op != agent.EventLock || e.Via != agent.ViaUnix || e.PID != uint32(os.Getpid()) || e.Exe == "" || e.User == "" {
		t.Fatalf("second %+v", e)
	}
	// Changing the level reaches the follower, as does what it lets through.
	if err := s.SetLogLevel(LevelDebug); err != nil {
		t.Fatal(err)
	}
	if e := next(); e.Op != agent.EventLogLevel || e.Detail != LevelDebug || e.PID != uint32(os.Getpid()) {
		t.Fatalf("level change %+v", e)
	}
	_, _ = s.List()
	if e := next(); e.Op != agent.EventList {
		t.Fatalf("at debug %+v", e)
	}
	if err := s.SetLogLevel(LevelInfo); err != nil || next().Op != agent.EventLogLevel {
		t.Fatal("back to info", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Follow: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Follow outlived its context")
	}
}

func TestFollow_agentWithNoLog(t *testing.T) {
	path := serve(t, New(Options{}, os.Stderr))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dir := filepath.Dir(path)
	plain, ready := filepath.Join(dir, "p.sock"), make(chan struct{})
	go func() {
		_ = agent.ListenAndServe(ctx, plain, sshagent.NewKeyring().(sshagent.ExtendedAgent), agent.WithReady(func() { close(ready) }))
	}()
	<-ready
	if err := Follow(ctx, func() string { return plain }, "", 0, func(agent.EventPage) {}); !Unavailable(err) {
		t.Errorf("err = %v", err)
	}
}
