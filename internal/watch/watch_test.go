package watch

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// served numbers the pipes: Windows' clock is too coarse to, and two with one
// name are one pipe.
var served atomic.Int64

// serve serves a keyring until ctx is done, with h unless it is nil, and
// returns where.
func serve(t *testing.T, ctx context.Context, h *agent.Hub) string {
	t.Helper()
	path := fmt.Sprintf(`\\.\pipe\sshush-watch-test-%d-%d`, os.Getpid(), served.Add(1))
	if goruntime.GOOS != "windows" {
		dir, err := os.MkdirTemp("/tmp", "sshush-watch-") // t.TempDir's can be too long
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		path = filepath.Join(dir, "a.sock")
	}
	var opts []agent.ClientOption
	if h != nil {
		opts = append(opts, agent.WithHub(h))
	}
	ready, failed := make(chan struct{}), make(chan error, 1)
	go func() {
		kr := sshagent.NewKeyring().(sshagent.ExtendedAgent)
		failed <- agent.ListenAndHandle(ctx, path, func(conn net.Conn) {
			agent.ServeClient(kr, conn, agent.ClientOf(conn), nil, opts...)
		}, agent.WithReady(func() { close(ready) }))
	}()
	select {
	case <-ready:
	case err := <-failed:
		t.Fatalf("serve %s: %v", path, err)
	}
	return path
}

func TestFollow(t *testing.T) {
	firstRetry, lastRetry = 10*time.Millisecond, 10*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := agent.NewHub()
	path := serve(t, ctx, h)
	pages, up := make(chan agent.WatchPage, 10), make(chan bool, 10)
	done := make(chan error, 1)
	go func() {
		done <- Follow(ctx, Options{
			SocketPath: func() string { return path },
			Connected:  func(on bool) { up <- on },
			Each: func(_ *agent.Session, p agent.WatchPage) error {
				pages <- p
				return nil
			},
		})
	}()
	next := func() agent.WatchPage {
		t.Helper()
		select {
		case p := <-pages:
			return p
		case <-time.After(5 * time.Second):
			t.Fatal("no page")
			return agent.WatchPage{}
		}
	}
	if p := next(); !p.Resync || !<-up {
		t.Fatalf("first page %+v", p)
	}
	h.Notify(agent.WatchState)
	if p := next(); p.Resync || !p.Has(agent.WatchState) {
		t.Fatalf("second page %+v", p)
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

func TestUnwatchable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := serve(t, ctx, nil)
	err := Follow(ctx, Options{SocketPath: func() string { return path }, Each: func(*agent.Session, agent.WatchPage) error { return nil }})
	if !Unavailable(err) {
		t.Errorf("err = %v", err)
	}
	if Supported(path) {
		t.Error("it is said to be watchable")
	}
}

func TestNext_waitsForAChangeOfState(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := agent.NewHub()
	path := serve(t, ctx, h)
	run, seq, err := Next(path, "", 0) // at once
	if err != nil || !Supported(path) {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		_, _, err := Next(path, run, seq)
		got <- err
	}()
	h.Notify(agent.WatchActivity)
	select {
	case err := <-got:
		t.Fatalf("returned for what was no change of state (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	h.Notify(agent.WatchState)
	select {
	case err := <-got:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("did not return for a change")
	}
}
