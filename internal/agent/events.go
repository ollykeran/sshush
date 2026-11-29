package agent

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	ssh "golang.org/x/crypto/ssh"
)

// What an [Event] records, for [Event.Op].
const (
	EventSign      = "sign"
	EventAdd       = "add"
	EventRemove    = "remove"
	EventRemoveAll = "remove-all"
	EventLoad      = "load"   // a vault key made usable for this session
	EventUnload    = "unload" // and the reverse
	EventLock      = "lock"
	EventUnlock    = "unlock"
	EventList      = "list"
	EventExtension = "extension"
	EventOpen      = "open"  // a connection
	EventClose     = "close" // and its end
	EventLogLevel  = "log-level"
	EventApproval  = "approval"   // a request to sign answered, or grants revoked
	EventKeyPolicy = "key-policy" // what must be asked before a key is used
	// EventCertExpired is a certificate dropped because it has expired.
	EventCertExpired = "cert-expired"
)

// Results, for [Event.Result].
const (
	ResultOK     = "ok"
	ResultFailed = "failed"
)

// EventLevel says how much detail must be asked for before an event is kept.
type EventLevel int

// The levels. LevelList is for a listing, kept at info only when asked for.
const (
	LevelInfo EventLevel = iota
	LevelList
	LevelDebug
)

// Event records one request to the agent. It never holds what was signed, a
// signature, a passphrase or key material.
type Event struct {
	// Run and Seq are the sink's: Run identifies the agent process, and Seq
	// counts up from 1 in it.
	Run  string    `json:"run"`
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Op   string    `json:"op"`
	// Detail is for EventExtension which, and for EventSign of a message
	// rather than a login "sshsig:" and its namespace.
	Detail string `json:"detail,omitempty"`
	Client
	KeyFP      string        `json:"key,omitempty"`
	KeyComment string        `json:"comment,omitempty"`
	Host       string        `json:"host,omitempty"`      // host key fingerprint, when session-bind gave one
	HostName   string        `json:"host_name,omitempty"` // what known_hosts calls it
	Flags      uint32        `json:"flags,omitempty"`
	Result     string        `json:"result"`
	Err        string        `json:"error,omitempty"`
	Duration   time.Duration `json:"duration_ns"`

	Level EventLevel `json:"-"`
}

// EventPage answers an [OpEvents] request.
type EventPage struct {
	Run    string  `json:"run"`
	Last   uint64  `json:"last"`  // ask for what follows with this
	Level  string  `json:"level"` // what is recorded now
	Events []Event `json:"events"`
}

// EventSink takes events and gives back recent ones. Implementations are safe
// for concurrent use; see package audit.
type EventSink interface {
	Record(Event)
	// Since returns the events after seq, waiting up to wait for one when
	// there are none yet.
	Since(seq uint64, wait time.Duration) EventPage
	// SetLevel changes what is kept from now on, and records by, which says
	// who asked, whatever the level was and becomes. It reports whether there
	// is such a level.
	SetLevel(level string, by Event) bool
}

// MaxEventWait is the longest an [OpEvents] request blocks.
const MaxEventWait = 30 * time.Second

func encodeEventsRequest(since uint64, wait time.Duration) []byte {
	b := binary.BigEndian.AppendUint64(nil, since)
	return binary.BigEndian.AppendUint32(b, uint32(wait/time.Millisecond))
}

func decodeEventsRequest(b []byte) (since uint64, wait time.Duration, err error) {
	if len(b) != 12 {
		return 0, 0, fmt.Errorf("agent: events request of %d bytes", len(b))
	}
	ms := binary.BigEndian.Uint32(b[8:])
	return binary.BigEndian.Uint64(b), min(time.Duration(ms)*time.Millisecond, MaxEventWait), nil
}

// Events asks the agent for what it recorded after sequence number since (0
// for all it remembers), waiting up to wait for something to be recorded when
// there is nothing. An agent that keeps no log reports [ErrOpUnknown] or
// [ErrOpUnsupported].
func (s *Session) Events(since uint64, wait time.Duration) (EventPage, error) {
	data, err := s.Op(OpEvents, encodeEventsRequest(since, min(wait, MaxEventWait)))
	if err != nil {
		return EventPage{}, err
	}
	var page EventPage
	if err := json.Unmarshal(data, &page); err != nil {
		return EventPage{}, fmt.Errorf("agent: events: %w", err)
	}
	return page, nil
}

// SetLogLevel changes how much the running agent records: "off", "info",
// "list" (info, and key listings) or "debug". It lasts until the agent stops;
// config says what it starts with. The change is itself recorded, always.
func (s *Session) SetLogLevel(level string) error {
	_, err := s.Op(OpSetLogLevel, []byte(level))
	return err
}

// MaxClientInfo is the longest client info an agent or relay takes.
const MaxClientInfo = 4096

// announceTimeout bounds the wait for the agent's reply to AnnounceClient.
const announceTimeout = 5 * time.Second

// AnnounceClient tells the agent on conn that what follows comes from c, for
// whom this process only carries it. It must come before any other request,
// and the agent believes it only of sshush itself. An agent that does not
// know the request refuses it, which is fine and not an error. An error means
// conn can no longer be used.
func AnnounceClient(conn net.Conn, c Client) error {
	info, err := json.Marshal(c)
	if err != nil {
		return err
	}
	const agentcExtension = 27
	body := ssh.Marshal(struct {
		Type     byte
		Name     string
		Contents []byte `ssh:"rest"`
	}{agentcExtension, ExtensionOp, EncodeOpRequest(OpClientInfo, info)})
	_ = conn.SetDeadline(time.Now().Add(announceTimeout))
	if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
		return err
	}
	// The reply is read by hand, not with an agent client: that would read on
	// and take bytes meant for the real client.
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > MaxClientInfo {
		return fmt.Errorf("agent: client info: reply of %d bytes", n)
	}
	if _, err := io.CopyN(io.Discard, conn, int64(n)); err != nil {
		return err
	}
	return conn.SetDeadline(time.Time{})
}
