// Package audit keeps the agent's log: what was asked of it, by which process,
// with which key, and how it went. The most recent events are held in memory,
// for the tray, the TUI and 'sshush logs -f'; all of them go to a file of JSON
// lines that only the user can read and, when asked for, to the Windows Event
// Log.
package audit

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// Values of [log].level.
const (
	LevelOff   = "off"
	LevelInfo  = "info"
	LevelDebug = "debug"
	// LevelList is info with list_requests on.
	LevelList = "list"
)

// nothing is the level that keeps no events.
const nothing agent.EventLevel = -1

var levels = map[string]agent.EventLevel{LevelOff: nothing, LevelInfo: agent.LevelInfo, LevelList: agent.LevelList, LevelDebug: agent.LevelDebug}

// ValidLevel reports whether level is one SetLevel takes.
func ValidLevel(level string) bool {
	_, ok := levels[level]
	return ok
}

// ringSize is how many events are kept in memory.
const ringSize = 500

// Options is the [log] section of the config.
type Options struct {
	Level        string // a Level constant; "" means info
	File         string // "" keeps no file
	MaxSizeMB    int
	Keep         int
	ListRequests bool // keep listings at info too
	EventLog     bool // Windows Event Log
	// Recorded, when set, is called after each event that is kept.
	Recorded func()
}

// Log is the agent's log. It implements [agent.EventSink].
type Log struct {
	warn     io.Writer
	recorded func()

	mu     sync.Mutex
	level  string
	run    string
	seq    uint64
	ring   []agent.Event // oldest first
	more   chan struct{} // closed when an event is recorded
	file   *rotatingFile
	failed bool // the file could not be written, and that has been said

	system systemLog
}

var _ agent.EventSink = (*Log)(nil)

// systemLog is the Windows Event Log.
type systemLog interface {
	write(e agent.Event)
	close()
}

// New opens the log o describes. One that is off keeps nothing, and makes no
// file, until it is turned on with SetLevel. A file or
// Event Log that cannot be opened is said on warn and done without: an agent
// with no log is better than no agent.
func New(o Options, warn io.Writer) *Log {
	l := &Log{run: strconv.FormatInt(time.Now().UnixNano(), 36), more: make(chan struct{}), warn: warn, recorded: o.Recorded}
	switch {
	case o.Level == LevelOff, o.Level == LevelDebug:
		l.level = o.Level
	case o.ListRequests:
		l.level = LevelList
	default:
		l.level = LevelInfo
	}
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 10
	}
	if o.File != "" && l.level == LevelOff {
		l.file = &rotatingFile{path: o.File, max: int64(o.MaxSizeMB) << 20, keep: o.Keep} // opened when written to
	} else if o.File != "" {
		f, err := openRotating(o.File, int64(o.MaxSizeMB)<<20, o.Keep)
		if err != nil {
			fmt.Fprintf(warn, "sshushd: agent log %s: %v; keeping it in memory only\n", o.File, err)
		}
		l.file = f
	}
	if o.EventLog {
		s, err := openSystemLog()
		if err != nil {
			fmt.Fprintf(warn, "sshushd: Windows Event Log: %v; not logging there\n", err)
		} else {
			l.system = s
		}
	}
	return l
}

// Record implements [agent.EventSink].
func (l *Log) Record(e agent.Event) {
	l.mu.Lock()
	if e.Level > levels[l.level] {
		l.mu.Unlock()
		return
	}
	l.recordLocked(e)
}

// SetLevel implements [agent.EventSink].
func (l *Log) SetLevel(level string, by agent.Event) bool {
	if !ValidLevel(level) {
		return false
	}
	l.mu.Lock()
	l.level = level
	l.recordLocked(by)
	return true
}

// recordLocked keeps e. The caller holds l.mu, which it releases.
func (l *Log) recordLocked(e agent.Event) {
	l.seq++
	e.Run, e.Seq = l.run, l.seq
	if len(l.ring) == ringSize {
		copy(l.ring, l.ring[1:])
		l.ring = l.ring[:ringSize-1]
	}
	l.ring = append(l.ring, e)
	close(l.more)
	l.more = make(chan struct{})
	if l.file != nil {
		if err := l.file.append(e); err != nil && !l.failed {
			l.failed = true
			fmt.Fprintf(l.warn, "sshushd: agent log: %v\n", err)
		}
	}
	system := l.system
	l.mu.Unlock()
	if system != nil {
		system.write(e)
	}
	if l.recorded != nil {
		l.recorded()
	}
}

// Since implements [agent.EventSink].
func (l *Log) Since(seq uint64, wait time.Duration) agent.EventPage {
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		l.mu.Lock()
		page := agent.EventPage{Run: l.run, Last: l.seq, Level: l.level, Events: []agent.Event{}}
		if seq > l.seq {
			seq = 0 // from an earlier run
		}
		for _, e := range l.ring {
			if e.Seq > seq {
				page.Events = append(page.Events, e)
			}
		}
		more := l.more
		l.mu.Unlock()
		if len(page.Events) > 0 || wait <= 0 {
			return page
		}
		select {
		case <-more:
		case <-timeout.C:
			return page
		}
	}
}

// Close closes the file and the Event Log. Events recorded after it are only
// kept in memory.
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.close()
		l.file = nil
	}
	if l.system != nil {
		l.system.close()
		l.system = nil
	}
}

// Line is e as a line for people. Text a client or a key's comment chose has
// its control characters escaped, so it cannot drive the terminal.
func Line(e agent.Event) string {
	var b strings.Builder
	b.WriteString(e.Time.Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "  %-6s", e.Op)
	if e.Detail != "" {
		b.WriteString(" " + Clean(e.Detail))
	}
	if key := Key(e); key != "" {
		b.WriteString(" " + key)
	}
	b.WriteString("  via=" + Clean(e.Via))
	if e.Remote != "" {
		name := "remote"
		if e.Via == agent.ViaWSL {
			name = "distro"
		}
		b.WriteString(" " + name + "=" + Clean(e.Remote))
	}
	if e.PID != 0 {
		fmt.Fprintf(&b, " pid=%d", e.PID)
	}
	if e.Exe != "" {
		b.WriteString(" exe=" + Clean(e.Exe))
	}
	if e.Host != "" {
		b.WriteString(" host=" + e.Host)
	}
	if e.HostName != "" {
		b.WriteString(" name=" + Clean(e.HostName))
	}
	b.WriteString("  " + e.Result)
	if e.Err != "" {
		b.WriteString(": " + Clean(e.Err))
	}
	return b.String()
}

// Key names the key e is about: its comment, else its fingerprint.
func Key(e agent.Event) string {
	if e.KeyComment != "" {
		return Clean(e.KeyComment)
	}
	return Clean(e.KeyFP)
}

// Host names the host e is for: as known_hosts does, else by its key's
// fingerprint.
func Host(e agent.Event) string {
	if e.HostName != "" {
		return Clean(e.HostName)
	}
	return e.Host
}

// App names the program e came from, for people: "git.exe", or
// "git (Ubuntu · WSL)".
func App(e agent.Event) string {
	name := Clean(e.App())
	if name == "" {
		name = "an unknown program"
	}
	switch e.Via {
	case agent.ViaWSL:
		if e.Remote != "" {
			return name + " (" + Clean(e.Remote) + " · WSL)"
		}
		return name + " (WSL)"
	case agent.ViaForwarded:
		return name + " (forwarded)"
	}
	return name
}

// Clean returns s with control and other unprintable characters escaped.
func Clean(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) < 0 {
		return s
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}
