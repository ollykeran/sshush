package bridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// The mux protocol carries many agent connections over one stream: the stdin
// and stdout of "sshush relay --mux", or a Hyper-V socket. Each side first
// sends a hello, which names its sshush version. The client then opens
// connections, each with an ID of its choosing, and either side sends data on
// them and closes them. A frame is
//
//	version(1) type(1) id(4) length(4) payload(length)
//
// with the numbers big-endian. The version is the protocol's and not
// sshush's, so two releases can talk to each other. A frame of a type that is
// not known is skipped.
const (
	muxVersion    = 1
	muxHeaderSize = 10
	// muxMaxPayload is the longest payload there is.
	muxMaxPayload = 32 << 10
	// muxWindow is how much a side may send on a connection before the other
	// has read it, so that one slow connection cannot hold up the rest.
	muxWindow = 256 << 10
	// muxMaxStreams is how many connections may be open at once.
	muxMaxStreams = 1024
)

type frameType byte

const (
	frameHello  frameType = 1 // id 0, a Hello as JSON
	frameOpen   frameType = 2 // the client, an agent.Client as JSON
	frameOpened frameType = 3 // an open went through
	frameData   frameType = 4
	frameClose  frameType = 5 // the reason, if any, as text
	frameWindow frameType = 6 // how many more bytes may be sent, 4 bytes
)

type frame struct {
	kind    frameType
	id      uint32
	payload []byte
}

// Hello is what each side says first.
type Hello struct {
	Version  string   `json:"version"`
	Features []string `json:"features,omitempty"`
}

func appendFrame(b []byte, f frame) []byte {
	b = append(b, muxVersion, byte(f.kind))
	b = binary.BigEndian.AppendUint32(b, f.id)
	b = binary.BigEndian.AppendUint32(b, uint32(len(f.payload)))
	return append(b, f.payload...)
}

func readFrame(r io.Reader) (frame, error) {
	var h [muxHeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return frame{}, err
	}
	if h[0] != muxVersion {
		return frame{}, fmt.Errorf("bridge: mux protocol version %d, want %d", h[0], muxVersion)
	}
	n := binary.BigEndian.Uint32(h[6:])
	if n > muxMaxPayload {
		return frame{}, fmt.Errorf("bridge: mux frame of %d bytes", n)
	}
	f := frame{kind: frameType(h[1]), id: binary.BigEndian.Uint32(h[2:]), payload: make([]byte, n)}
	if _, err := io.ReadFull(r, f.payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return frame{}, err
	}
	return f, nil
}

// errMuxClosed is the error of a connection whose mux has gone.
var errMuxClosed = errors.New("bridge: the relay has gone")

// refusedError is why the other side would not open a connection.
type refusedError string

func (e refusedError) Error() string {
	if e == "" {
		return "bridge: the relay refused the connection"
	}
	return string(e)
}

// mux is one side of a stream that carries connections.
type mux struct {
	rwc  io.ReadWriteCloser
	peer Hello

	writing sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*muxStream
	lastID  uint32
	closed  bool
	done    chan struct{}
	// idleAfter is how long a mux with no connections stays, 0 for good.
	idleAfter time.Duration
	idle      *time.Timer
	// retiring is set on a mux that is to close once it has no connections.
	retiring bool

	// accept is called, on a goroutine of its own, for each connection the
	// other side opens. Nil refuses them all.
	accept func(s *muxStream, c agent.Client)
}

// newMux exchanges hellos over rwc, within timeout, and then runs the mux. It
// closes rwc on an error.
func newMux(rwc io.ReadWriteCloser, me Hello, timeout time.Duration, accept func(*muxStream, agent.Client)) (*mux, error) {
	m := &mux{rwc: rwc, streams: map[uint32]*muxStream{}, done: make(chan struct{}), accept: accept}
	result := make(chan error, 1)
	go func() { result <- m.hello(me) }()
	select {
	case err := <-result:
		if err != nil {
			_ = rwc.Close()
			return nil, err
		}
	case <-time.After(timeout):
		_ = rwc.Close()
		return nil, errors.New("bridge: the other side did not say hello in time")
	}
	go m.read()
	return m, nil
}

func (m *mux) hello(me Hello) error {
	said, err := json.Marshal(me)
	if err != nil {
		return err
	}
	// Sent while the other side's is read: neither is bound to read first.
	sent := make(chan error, 1)
	go func() { sent <- m.send(frame{kind: frameHello, payload: said}) }()
	f, err := readFrame(m.rwc)
	if err != nil {
		return fmt.Errorf("bridge: hello: %w", err)
	}
	if f.kind != frameHello {
		return errors.New("bridge: the other side did not say hello")
	}
	if err := json.Unmarshal(f.payload, &m.peer); err != nil {
		return fmt.Errorf("bridge: hello: %w", err)
	}
	return <-sent
}

func (m *mux) send(f frame) error {
	// The other side would end the mux over it.
	if len(f.payload) > muxMaxPayload {
		return fmt.Errorf("bridge: mux frame of %d bytes", len(f.payload))
	}
	b := appendFrame(make([]byte, 0, muxHeaderSize+len(f.payload)), f)
	m.writing.Lock()
	defer m.writing.Unlock()
	_, err := m.rwc.Write(b)
	return err
}

// close ends the mux and every connection on it.
func (m *mux) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	streams := m.streams
	m.streams = map[uint32]*muxStream{}
	if m.idle != nil {
		m.idle.Stop()
	}
	close(m.done)
	m.mu.Unlock()
	for _, s := range streams {
		s.end(errMuxClosed)
	}
	_ = m.rwc.Close()
}

// retire closes the mux once its last connection has.
func (m *mux) retire() {
	m.mu.Lock()
	m.retiring = true
	empty := len(m.streams) == 0
	m.mu.Unlock()
	if empty {
		m.close()
	}
}

// closeWhenIdle has the mux close when it has had no connections for d.
func (m *mux) closeWhenIdle(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.idleAfter = d
	m.restIfIdle()
}

// restIfIdle starts the idle timer when there are no connections. m.mu is held.
func (m *mux) restIfIdle() {
	if m.idleAfter == 0 || m.closed || len(m.streams) > 0 {
		return
	}
	if m.idle != nil {
		m.idle.Stop()
	}
	m.idle = time.AfterFunc(m.idleAfter, func() {
		m.mu.Lock()
		empty := len(m.streams) == 0
		m.retiring = m.retiring || empty // nothing opens between here and close
		m.mu.Unlock()
		if empty {
			m.close()
		}
	})
}

func (m *mux) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed || m.retiring
}

// read handles what the other side sends until it stops. It never waits for a
// connection: what is sent on one goes into that connection's buffer.
func (m *mux) read() {
	defer m.close()
	for {
		f, err := readFrame(m.rwc)
		if err != nil {
			return
		}
		m.mu.Lock()
		s := m.streams[f.id]
		m.mu.Unlock()
		switch f.kind {
		case frameOpen:
			if s != nil || !m.opened(f) {
				return
			}
		case frameOpened:
			if s != nil {
				s.setOpened()
			}
		case frameData:
			// Sending more than was allowed is the one thing that cannot be
			// put right, as there is nowhere to put it.
			if s != nil && !s.receive(f.payload) {
				return
			}
		case frameClose:
			if s != nil {
				s.end(refusedError(f.payload))
				m.forget(s)
			}
		case frameWindow:
			if len(f.payload) != 4 {
				return
			}
			if s != nil && !s.allow(binary.BigEndian.Uint32(f.payload)) {
				return
			}
		}
	}
}

// opened handles the other side opening a connection, and reports whether the
// mux can go on.
func (m *mux) opened(f frame) bool {
	var c agent.Client
	if len(f.payload) > agent.MaxClientInfo || json.Unmarshal(f.payload, &c) != nil {
		return false
	}
	m.mu.Lock()
	refuse := m.accept == nil || len(m.streams) >= muxMaxStreams
	var s *muxStream
	if !refuse && !m.closed {
		s = newStream(m, f.id)
		m.streams[f.id] = s
	}
	m.mu.Unlock()
	switch {
	case refuse:
		go func() { _ = m.send(frame{frameClose, f.id, []byte("too many connections")}) }()
	case s != nil:
		go m.accept(s, c)
	}
	return true
}

// open opens a connection for c, waiting at most timeout. The error is a
// refusedError when the other side answered and would not.
func (m *mux) open(c agent.Client, timeout time.Duration) (*muxStream, error) {
	info, err := json.Marshal(c)
	if err != nil || len(info) > agent.MaxClientInfo {
		info = []byte("{}")
	}
	m.mu.Lock()
	if m.closed || m.retiring {
		m.mu.Unlock()
		return nil, errMuxClosed
	}
	if len(m.streams) >= muxMaxStreams {
		m.mu.Unlock()
		return nil, refusedError("too many connections")
	}
	for m.lastID++; m.lastID == 0 || m.streams[m.lastID] != nil; m.lastID++ {
	}
	s := newStream(m, m.lastID)
	m.streams[s.id] = s
	if m.idle != nil {
		m.idle.Stop()
	}
	m.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	// A peer that has stopped reading can hold up the write as well, so it is
	// under the same timeout.
	go func() {
		if m.send(frame{frameOpen, s.id, info}) != nil {
			m.close()
		}
	}()
	select {
	case <-s.opened:
		return s, nil
	case <-s.ended:
		// Both can be ready, for a connection that was over at once.
		select {
		case <-s.opened:
			return s, nil
		default:
			return nil, s.why()
		}
	case <-timer.C:
		m.close() // a relay that does not answer is no use to anybody
		return nil, errMuxClosed
	}
}

// forget drops the connection s.
func (m *mux) forget(s *muxStream) {
	m.mu.Lock()
	if m.streams[s.id] != s {
		m.mu.Unlock()
		return
	}
	delete(m.streams, s.id)
	done := m.retiring && len(m.streams) == 0
	m.restIfIdle()
	m.mu.Unlock()
	if done {
		m.close()
	}
}

// muxStream is one connection on a mux.
type muxStream struct {
	m      *mux
	id     uint32
	opened chan struct{}
	ended  chan struct{}

	mu       sync.Mutex
	changed  *sync.Cond
	in       bytes.Buffer
	unread   int // bytes the other side has sent and not been given back
	taken    int // bytes read and not yet given back
	credit   int // bytes this side may send
	err      error
	isOpened bool
	closed   bool // by this side: what is still in the buffer is dropped
}

func newStream(m *mux, id uint32) *muxStream {
	s := &muxStream{m: m, id: id, credit: muxWindow, opened: make(chan struct{}), ended: make(chan struct{})}
	s.changed = sync.NewCond(&s.mu)
	return s
}

func (s *muxStream) setOpened() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isOpened {
		s.isOpened = true
		close(s.opened)
	}
}

// end is called when the connection is over, with why.
func (s *muxStream) end(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = err
		close(s.ended)
		s.changed.Broadcast()
	}
}

func (s *muxStream) why() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *muxStream) receive(b []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unread+len(b) > muxWindow {
		return false
	}
	if s.err != nil || s.closed {
		return true
	}
	s.unread += len(b)
	s.in.Write(b)
	s.changed.Broadcast()
	return true
}

func (s *muxStream) allow(n uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > muxWindow || s.credit+int(n) > muxWindow {
		return false
	}
	s.credit += int(n)
	s.changed.Broadcast()
	return true
}

// Read returns what the other side sent, and io.EOF after it has closed.
func (s *muxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	for s.in.Len() == 0 && s.err == nil && !s.closed {
		s.changed.Wait()
	}
	if s.closed || s.in.Len() == 0 {
		s.mu.Unlock()
		return 0, io.EOF
	}
	n, _ := s.in.Read(p)
	s.taken += n
	give := 0
	if s.err == nil && s.taken >= muxWindow/2 {
		give, s.taken = s.taken, 0
		s.unread -= give
	}
	s.mu.Unlock()
	if give > 0 {
		_ = s.m.send(frame{frameWindow, s.id, binary.BigEndian.AppendUint32(nil, uint32(give))})
	}
	return n, nil
}

func (s *muxStream) Write(p []byte) (int, error) {
	sent := 0
	for sent < len(p) {
		s.mu.Lock()
		for s.credit == 0 && s.err == nil && !s.closed {
			s.changed.Wait()
		}
		if s.err != nil || s.closed {
			s.mu.Unlock()
			return sent, io.ErrClosedPipe
		}
		n := min(len(p)-sent, s.credit, muxMaxPayload)
		s.credit -= n
		s.mu.Unlock()
		if err := s.m.send(frame{frameData, s.id, p[sent : sent+n]}); err != nil {
			s.m.close()
			return sent, err
		}
		sent += n
	}
	return sent, nil
}

// Close ends the connection.
func (s *muxStream) Close() error { return s.closeWith("") }

func (s *muxStream) closeWith(reason string) error {
	s.mu.Lock()
	again := s.closed
	s.closed = true
	over := s.err != nil
	s.changed.Broadcast()
	s.mu.Unlock()
	if again {
		return nil
	}
	if !over {
		// Sent before the ID is free for the next connection.
		_ = s.m.send(frame{frameClose, s.id, []byte(reason)})
	}
	s.end(io.ErrClosedPipe)
	s.m.forget(s)
	return nil
}

// Opener connects a client to the agent, for [ServeMux].
type Opener func(c agent.Client) (io.ReadWriteCloser, error)

// ServeMux serves the connections that the other side of rwc opens, each to
// what open returns, until rwc ends. It closes rwc.
func ServeMux(rwc io.ReadWriteCloser, me Hello, open Opener) error {
	m, err := newMux(rwc, me, startTimeout, func(s *muxStream, c agent.Client) {
		conn, err := open(c)
		if err != nil {
			reason := err.Error()
			_ = s.closeWith(reason[:min(len(reason), 1000)])
			return
		}
		defer s.Close()
		defer conn.Close()
		if s.m.send(frame{kind: frameOpened, id: s.id}) != nil {
			return
		}
		Relay(conn, s, s)
	})
	if err != nil {
		return err
	}
	<-m.done
	return nil
}
