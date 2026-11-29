package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"
)

// What a [WatchEvent] says, for [WatchEvent.Kind]. Most say only that there is
// something to ask for: each kind of thing has an operation that gives it, and
// that decides who may have it.
const (
	// WatchState: it was locked or unlocked, or its keys or what is kept of
	// them changed.
	WatchState = "state"
	// WatchActivity: the log has more (see [Session.Events]).
	WatchActivity = "activity"
	// WatchApproval: what waits for the user's approval changed (see
	// [Session.Approvals]).
	WatchApproval = "approval-request"
	// WatchPassphrase: a key that is listed was asked for, and needs its
	// passphrase first.
	WatchPassphrase = "passphrase-request"
	// WatchCertExpiring: a loaded key's certificate expires soon.
	WatchCertExpiring = "cert-expiring"
	// WatchTouch: a key in hardware is about to be used, and waits for the
	// user's touch, PIN or Windows Hello.
	WatchTouch = "touch-request"
)

// WatchEvent is one thing that happened, as [OpWatch] tells of it.
type WatchEvent struct {
	Seq  uint64 `json:"seq"`
	Kind string `json:"kind"`
	// The key it is about, for WatchPassphrase and WatchCertExpiring, and for
	// the latter when the certificate expires.
	KeyFP      string     `json:"key,omitempty"`
	KeyComment string     `json:"comment,omitempty"`
	Expires    *time.Time `json:"expires,omitempty"`
	// Detail is what is asked of the user, for WatchTouch.
	Detail string `json:"detail,omitempty"`
}

// WatchPage answers an [OpWatch] request.
type WatchPage struct {
	Run string `json:"run"` // identifies the agent process
	Seq uint64 `json:"seq"` // ask for what follows with this
	// Resync reports that events may have been missed: everything is to be
	// asked for anew.
	Resync bool         `json:"resync,omitempty"`
	Events []WatchEvent `json:"events"`
}

// Has reports whether there is an event of this kind, or one may have been
// missed.
func (p WatchPage) Has(kind string) bool {
	return p.Resync || slices.ContainsFunc(p.Events, func(e WatchEvent) bool { return e.Kind == kind })
}

// MaxWatchWait is the longest an [OpWatch] request blocks.
const MaxWatchWait = 25 * time.Second

// watchRing is how many events are kept. Of those that say no more than their
// kind only the latest is, so this goes a long way.
const watchRing = 64

// Hub is where the parts of an agent say that something happened, for the
// front ends that watch. It also keeps what [Session.Info] asks for. Its
// methods are safe for concurrent use, and those that tell it something do
// nothing on a nil Hub.
type Hub struct {
	run string

	mu     sync.Mutex
	seq    uint64
	ring   []WatchEvent  // oldest first
	lost   uint64        // the number of the last event the ring had no room for
	more   chan struct{} // closed when there is another event
	closed bool

	info infoKeeper
}

// NewHub returns a Hub for an agent that starts now.
func NewHub() *Hub {
	now := time.Now()
	// Numbers start at 1, so that 0 is always somebody who has seen none.
	return &Hub{run: strconv.FormatInt(now.UnixNano(), 36), seq: 1, more: make(chan struct{}), info: infoKeeper{started: now}}
}

// Publish has those that watch told of e.
func (h *Hub) Publish(e WatchEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.seq++
	e.Seq = h.seq
	if e.KeyFP == "" {
		// The later of two that say the same says it all: it has the higher
		// number, so nobody who asks misses it.
		h.ring = slices.DeleteFunc(h.ring, func(o WatchEvent) bool { return o.Kind == e.Kind && o.KeyFP == "" })
	}
	if len(h.ring) == watchRing {
		h.lost = h.ring[0].Seq
		h.ring = slices.Delete(h.ring, 0, 1)
	}
	h.ring = append(h.ring, e)
	close(h.more)
	h.more = make(chan struct{})
}

// Notify is Publish of an event that says no more than its kind.
func (h *Hub) Notify(kind string) { h.Publish(WatchEvent{Kind: kind}) }

// Close ends every watch: the agent is stopping.
func (h *Hub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		close(h.more)
	}
}

var errHubClosed = errors.New("agent: stopping")

// Since returns the events after number seq, waiting up to wait for one when
// there are none yet. Number 0 is for one who has seen none, and is told at
// once where things are. A number from another run of the agent is told by
// [WatchPage.Run].
func (h *Hub) Since(seq uint64, wait time.Duration) (WatchPage, error) {
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return WatchPage{}, errHubClosed
		}
		page := WatchPage{Run: h.run, Seq: h.seq, Events: []WatchEvent{}}
		page.Resync = seq == 0 || seq > h.seq || seq < h.lost
		if !page.Resync {
			for _, e := range h.ring {
				if e.Seq > seq {
					page.Events = append(page.Events, e)
				}
			}
		}
		more := h.more
		h.mu.Unlock()
		if page.Resync || len(page.Events) > 0 || wait <= 0 {
			return page, nil
		}
		select {
		case <-more:
		case <-timeout.C:
			return page, nil
		}
	}
}

// WithHub has h told of what the connection's requests change, and [OpWatch]
// and [OpInfo] answered from it.
func WithHub(h *Hub) ClientOption {
	return func(a *loggingAgent) { a.hub = h }
}

// ApprovalListener is implemented by an [Approver] that parks requests only
// while a front end listens for them. done says that it no longer does.
type ApprovalListener interface {
	Listen() (done func())
}

// expiringNow is those of certs that end within before of now and are not yet
// in said, which they are added to.
func expiringNow(certs []WatchEvent, now time.Time, before time.Duration, said map[string]bool) []WatchEvent {
	var out []WatchEvent
	for _, e := range certs {
		if e.Expires == nil {
			continue
		}
		id := e.KeyFP + " " + e.Expires.String()
		if left := e.Expires.Sub(now); left > 0 && left <= before && !said[id] {
			said[id] = true
			e.Kind = WatchCertExpiring
			out = append(out, e)
		}
	}
	return out
}

// WatchExpiring tells of certificates about to expire, among those list gives,
// each once and within before of its end, until ctx is done.
func (h *Hub) WatchExpiring(ctx context.Context, before time.Duration, list func() []WatchEvent) {
	said := map[string]bool{}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		for _, e := range expiringNow(list(), time.Now(), before, said) {
			h.Publish(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Watch asks the agent for what happened after event seq, waiting up to wait
// when nothing has. Seq 0 asks where things are, and is answered at once. With
// approvals, the agent takes this program to be one that asks the user, while
// it waits. An agent from before there was this reports [ErrOpUnknown] or
// [ErrOpUnsupported].
func (s *Session) Watch(seq uint64, wait time.Duration, approvals bool) (WatchPage, error) {
	req := append(encodeEventsRequest(seq, min(wait, MaxWatchWait)), 0)
	if approvals {
		req[len(req)-1] = 1
	}
	var page WatchPage
	err := s.jsonOp(OpWatch, req, &page)
	return page, err
}

// watch answers [OpWatch], for those [OpEvents] is for.
func (a *loggingAgent) watch(payload []byte) []byte {
	if !a.frontEnd() {
		return EncodeOpResponse(StatusRefused, nil)
	}
	if len(payload) != 13 {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	seq, ms := binary.BigEndian.Uint64(payload), binary.BigEndian.Uint32(payload[8:])
	wait := min(time.Duration(ms)*time.Millisecond, MaxWatchWait)
	if l, ok := a.approver.(ApprovalListener); ok && payload[12] == 1 && wait > 0 {
		defer l.Listen()()
	}
	page, err := a.hub.Since(seq, wait)
	if err != nil {
		return EncodeOpResponse(StatusInternal, nil)
	}
	data, err := json.Marshal(page)
	if err != nil {
		return EncodeOpResponse(StatusInternal, nil)
	}
	return EncodeOpResponse(StatusOK, data)
}

// changesState are the operations after which [WatchState] is told of.
var changesState = map[byte]bool{
	OpUnlock: true, OpLock: true, OpUnlockRecovery: true, OpUnlockWrapped: true,
	OpSessionLoad: true, OpSessionUnload: true, OpSetAutoload: true, OpSetComment: true,
	OpAddKey: true, OpChangePassphrase: true, OpSetRecovery: true, OpRescanPending: true,
	OpSetKeyPolicy: true, OpSetCertificate: true, OpPersistConstraints: true, OpSetKeyHosts: true,
	OpEditKeyMeta: true, OpRotateKey: true, OpMergeVault: true,
}

// changed tells of a change of state, if err says that there was one.
func (a *loggingAgent) changed(err error) {
	if err == nil {
		a.hub.Notify(WatchState)
	}
}
