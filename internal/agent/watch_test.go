package agent

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	sshagent "golang.org/x/crypto/ssh/agent"
)

func since(t *testing.T, h *Hub, seq uint64, wait time.Duration) WatchPage {
	t.Helper()
	p, err := h.Since(seq, wait)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHub_firstAndTimeout(t *testing.T) {
	h := NewHub()
	first := since(t, h, 0, time.Minute) // at once
	if !first.Resync || first.Seq == 0 || first.Run == "" {
		t.Fatalf("first: %+v", first)
	}
	start := time.Now()
	p := since(t, h, first.Seq, 50*time.Millisecond)
	if p.Resync || len(p.Events) != 0 || p.Seq != first.Seq {
		t.Errorf("nothing happened: %+v", p)
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Error("did not wait")
	}
}

func TestHub_concurrentWatchers(t *testing.T) {
	h := NewHub()
	seq := since(t, h, 0, 0).Seq
	var wg sync.WaitGroup
	pages := make([]WatchPage, 8)
	for i := range pages {
		wg.Go(func() { pages[i], _ = h.Since(seq, 5*time.Second) })
	}
	time.Sleep(20 * time.Millisecond)
	h.Notify(WatchState)
	wg.Wait()
	for i, p := range pages {
		if !p.Has(WatchState) || p.Resync || p.Has(WatchActivity) {
			t.Errorf("watcher %d: %+v", i, p)
		}
	}
}

func TestHub_laggingWatcherResyncs(t *testing.T) {
	h := NewHub()
	seq := since(t, h, 0, 0).Seq
	// Events that say no more than their kind never push anything out.
	for range 10 * watchRing {
		h.Notify(WatchActivity)
	}
	if p := since(t, h, seq, 0); p.Resync || len(p.Events) != 1 {
		t.Errorf("after notifications: %+v", p)
	}
	for range watchRing + 1 {
		h.Publish(WatchEvent{Kind: WatchPassphrase, KeyFP: "SHA256:x"})
	}
	if p := since(t, h, seq, 0); !p.Resync || !p.Has(WatchState) {
		t.Errorf("a watcher that missed events: %+v", p)
	}
	if p := since(t, h, since(t, h, 0, 0).Seq+100, 0); !p.Resync {
		t.Error("a number from another run is taken for this one's")
	}
}

func TestHub_closeWakes(t *testing.T) {
	h := NewHub()
	seq := since(t, h, 0, 0).Seq
	done := make(chan error, 1)
	go func() {
		_, err := h.Since(seq, time.Minute)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	h.Close()
	h.Close()
	h.Notify(WatchState)
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error from an agent that stops")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a watcher was not woken")
	}
}

func TestHub_nilTakesEverything(t *testing.T) {
	var h *Hub
	h.Notify(WatchState)
	h.Serving(Endpoint{})
	h.signedOne(time.Now())
	h.saw(Client{Via: ViaWSL, Remote: "x"}, time.Now())
	h.Close()
}

func watchReq(seq uint64) []byte {
	return EncodeOpRequest(OpWatch, append(encodeEventsRequest(seq, 0), 0))
}

func TestWatch_onlyForFrontEnds(t *testing.T) {
	for _, c := range []Client{
		{Via: ViaForwarded, Exe: "sshush"}, {Via: ViaPageant, Exe: "sshush.exe"}, {Via: ViaPipe, Exe: "evil.exe"}, {Via: ViaPipe},
	} {
		a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), c, nil, WithHub(NewHub()))
		for _, req := range [][]byte{watchReq(0), EncodeOpRequest(OpInfo, nil)} {
			resp, err := a.Extension(ExtensionOp, req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeOpResponse(resp); !errors.Is(err, ErrRefused) {
				t.Errorf("%+v op %d: %v, want refused", c, req[1], err)
			}
		}
	}
	a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), frontEndClient, nil, WithHub(NewHub()))
	if resp, _ := a.Extension(ExtensionOp, EncodeOpRequest(OpWatch, []byte("short"))); resp[1] != StatusBadRequest {
		t.Errorf("malformed: status %d", resp[1])
	}
}

func TestWatch_tellsOfChangesAlone(t *testing.T) {
	h := NewHub()
	a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), frontEndClient, nil, WithHub(h))
	priv, signer := testSigner(t)
	seq := since(t, h, 0, 0).Seq
	changed := func(what string, want bool) {
		t.Helper()
		p := since(t, h, seq, 0)
		seq = p.Seq
		if p.Has(WatchState) != want {
			t.Errorf("%s: told of a change %v, want %v", what, !want, want)
		}
	}
	_ = a.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "k"})
	changed("add", true)
	_, _ = a.List()
	changed("list", false)
	_, _ = a.Sign(signer.PublicKey(), []byte("x"))
	changed("sign", false)
	if a.Unlock([]byte("x")) == nil {
		t.Fatal("unlocked what was not locked")
	}
	changed("unlock that failed", false)
	_ = a.Lock([]byte("x"))
	changed("lock", true)
	_ = a.Unlock([]byte("x"))
	changed("unlock", true)
	_ = a.Remove(signer.PublicKey())
	changed("remove", true)

	resp, _ := a.Extension(ExtensionOp, EncodeOpRequest(OpInfo, nil))
	data, err := DecodeOpResponse(resp)
	var i Info
	if err != nil || json.Unmarshal(data, &i) != nil || i.Signed != 1 {
		t.Errorf("info %s: %v; want 1 signature", data, err)
	}
}

func TestInfo_countsADayAndBoundsDistros(t *testing.T) {
	h := NewHub()
	day := time.Date(2026, 1, 2, 23, 59, 0, 0, time.Local)
	h.signedOne(day)
	h.signedOne(day)
	if i := h.Info(day); i.Signed != 2 {
		t.Errorf("signed %d, want 2", i.Signed)
	}
	if i := h.Info(day.Add(time.Hour)); i.Signed != 0 {
		t.Errorf("the next day: signed %d", i.Signed)
	}
	for i := range 2 * maxDistros {
		h.saw(Client{Via: ViaWSL, Remote: string(rune('A' + i))}, day)
	}
	h.saw(Client{Via: ViaPipe, Remote: "no distro"}, day)
	if n := len(h.Info(day).Distros); n != maxDistros {
		t.Errorf("%d distros kept", n)
	}
}

func TestExpiringNow(t *testing.T) {
	now := time.Now()
	soon, later, gone := now.Add(10*time.Minute), now.Add(time.Hour), now.Add(-time.Second)
	certs := []WatchEvent{{KeyFP: "a", Expires: &soon}, {KeyFP: "b", Expires: &later}, {KeyFP: "c", Expires: &gone}, {KeyFP: "d"}}
	said := map[string]bool{}
	got := expiringNow(certs, now, 15*time.Minute, said)
	if len(got) != 1 || got[0].KeyFP != "a" || got[0].Kind != WatchCertExpiring {
		t.Errorf("got %+v", got)
	}
	if again := expiringNow(certs, now, 15*time.Minute, said); len(again) != 0 {
		t.Errorf("said again: %+v", again)
	}
}
