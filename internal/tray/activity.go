package tray

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// The Activity page shows what the agent was asked to do, as its log says,
// and keeps up as it happens. The tray can also say so in a notification. What
// either shows is worked out here, so it is tested on every OS;
// activity_windows.go only draws it.

// Activity page item IDs, apart from the other pages'.
const (
	idActFilterLabel = 500 + iota
	idActFilter
	idActOpenLog
	idActList
	idActNotify
	idActNotifyMarked
	idActAskLabel
	idActAsk
	idActAskHello
	idActGrants
	idActNotifyCert
)

// activityPage holds every control on the Activity page.
var activityPage = func() map[uint16]bool {
	m := map[uint16]bool{}
	for id := uint16(idActFilterLabel); id <= idActNotifyCert; id++ {
		m[id] = true
	}
	return m
}()

// activityColumns heads the list; activityRow fills it in this order.
var activityColumns = []string{"Time", "Program", "Request", "Key", "Host", "Result"}

// activityAppColumn is the column the program's icon is in.
const activityAppColumn = 1

// activityRow renders one event.
func activityRow(e agent.Event) []string {
	result := "OK"
	if e.Result == agent.ResultFailed {
		result = "Failed"
		if e.Err != "" {
			result += ": " + audit.Clean(strings.TrimPrefix(e.Err, "agent: "))
		}
	}
	return []string{e.Time.Local().Format("02 Jan 15:04:05"), audit.App(e), requestLabel(e), audit.Key(e), audit.Host(e), result}
}

// extensionLabels name sshush's own requests.
var extensionLabels = map[string]string{
	"vault-locked":        "Ask if locked",
	"set-autoload":        "Change autoload",
	"set-comment":         "Rename key",
	"list-identities":     "List vault keys",
	"change-passphrase":   "Change passphrase",
	"set-recovery":        "Change recovery phrase",
	"pending-keys":        "List waiting keys",
	"rescan-pending":      "Look for key files",
	"wrap-master-key":     "Set up quick unlock",
	"set-certificate":     "Attach certificate",
	"persist-constraints": "Keep constraints",
	"set-key-hosts":       "Change key's hosts",
	"edit-key-meta":       "Edit key details",
	"merge-vault":         "Merge vault",
}

// requestLabel names what was asked for.
func requestLabel(e agent.Event) string {
	switch e.Op {
	case agent.EventSign:
		if ns, ok := strings.CutPrefix(e.Detail, "sshsig:"); ok {
			return "Sign for " + audit.Clean(ns)
		}
		return "Sign"
	case agent.EventAdd:
		return "Add key"
	case agent.EventRemove:
		return "Remove key"
	case agent.EventRemoveAll:
		return "Remove all keys"
	case agent.EventLoad:
		return "Load key"
	case agent.EventUnload:
		return "Unload key"
	case agent.EventLock:
		return "Lock"
	case agent.EventUnlock:
		return "Unlock"
	case agent.EventList:
		return "List keys"
	case agent.EventLogLevel:
		return "Log level"
	case agent.EventApproval:
		return "Approval: " + audit.Clean(e.Detail)
	case agent.EventKeyPolicy:
		return "Key policy"
	case agent.EventOpen:
		return "Connect"
	case agent.EventClose:
		return "Disconnect"
	case agent.EventCertExpired:
		return "Certificate expired"
	}
	if label, ok := extensionLabels[e.Detail]; ok && e.Op == agent.EventExtension {
		return label
	}
	if e.Detail != "" {
		return audit.Clean(e.Detail)
	}
	return e.Op
}

// activityMatches reports whether e has every word of filter somewhere in
// what its row says, or in its program's path, its fingerprint or its way in.
func activityMatches(e agent.Event, filter string) bool {
	text := strings.ToLower(strings.Join(append(activityRow(e), e.Exe, e.KeyFP, e.Via, e.Op, e.Detail), "\n"))
	for _, word := range strings.Fields(strings.ToLower(filter)) {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

// activityMax is how many events the tray keeps.
const activityMax = 500

// activityLog is the events the tray has been told of. It is safe for
// concurrent use.
type activityLog struct {
	mu     sync.Mutex
	level  string        // what the agent records, "" when not known
	events []agent.Event // newest first
	err    error         // why there are none to be had
}

// add takes a page of events from the agent. Those of an agent that has since
// restarted are kept.
func (l *activityLog) add(page agent.EventPage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level, l.err = page.Level, nil
	for _, e := range page.Events {
		l.events = slices.Insert(l.events, 0, e)
	}
	if len(l.events) > activityMax {
		l.events = l.events[:activityMax]
	}
}

// recording is the level the agent was last known to record at, or "".
func (l *activityLog) recording() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.level
}

// setRecording notes that the agent has been told to record at level.
func (l *activityLog) setRecording(level string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

// fail notes that the agent has no log to give.
func (l *activityLog) fail(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level, l.err = "", err
}

// matching returns the events that match filter, newest first, and what to
// say about them.
func (l *activityLog) matching(filter string) (events []agent.Event, status string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.events {
		if activityMatches(e, filter) {
			events = append(events, e)
		}
	}
	switch {
	case l.err != nil:
		status = "The running agent gives no log: it is off in config, another program's, or from before this version."
	case l.level == audit.LevelOff:
		status = "The agent's log is off. Turn it on in Settings."
	case len(l.events) == 0:
		status = "Nothing recorded since the agent started."
	case len(events) == 0:
		status = "Nothing matches the filter."
	default:
		status = "Showing the last " + plural(len(events), "request") + ". The log file has the rest."
	}
	return events, status
}

// NotifyPolicy is when the tray says that a key was used.
type NotifyPolicy struct {
	On bool
	// MarkedOnly keeps it to the keys in Marked.
	MarkedOnly bool
	// Marked holds the fingerprints of the keys marked "Notify when used".
	Marked map[string]bool
	// CertExpiry says so before a loaded key's certificate expires.
	CertExpiry bool
}

// wants reports whether e is to be notified of.
func (p NotifyPolicy) wants(e agent.Event) bool {
	return p.On && e.Op == agent.EventSign && e.Result == agent.ResultOK && (!p.MarkedOnly || p.Marked[e.KeyFP])
}

// toggled is p with the mark on key fp flipped.
func (p NotifyPolicy) toggled(fp string) NotifyPolicy {
	p.Marked = maps.Clone(p.Marked)
	if p.Marked == nil {
		p.Marked = map[string]bool{}
	}
	if p.Marked[fp] {
		delete(p.Marked, fp)
	} else {
		p.Marked[fp] = true
	}
	return p
}

// encode is the policy as it is kept in the registry: a line of three flags,
// then the marked keys, a line each.
func (p NotifyPolicy) encode() []byte {
	flag := func(on bool) string {
		if on {
			return "1"
		}
		return "0"
	}
	lines := append([]string{flag(p.On) + flag(p.MarkedOnly) + flag(p.CertExpiry)}, slices.Sorted(maps.Keys(p.Marked))...)
	return []byte(strings.Join(lines, "\n"))
}

// decodeNotifyPolicy reads what encode wrote. Anything else, nothing
// included, is the default: no notifications.
func decodeNotifyPolicy(b []byte) NotifyPolicy {
	lines := strings.Split(string(b), "\n")
	p := NotifyPolicy{Marked: map[string]bool{}}
	if n := len(lines[0]); n != 2 && n != 3 { // two before there was CertExpiry
		return p
	}
	p.CertExpiry = lines[0][2:] == "1"
	p.On, p.MarkedOnly = lines[0][0] == '1', lines[0][1] == '1'
	for _, fp := range lines[1:] {
		if fp != "" {
			p.Marked[fp] = true
		}
	}
	return p
}

// notifyEvery is the least time between two notifications that say the same:
// one git command can sign several times.
const notifyEvery = 5 * time.Second

// notifier decides what is said in a notification.
type notifier struct {
	started time.Time // events from before are history
	said    map[string]time.Time
}

// text is what to say about e, or "" for nothing.
func (n *notifier) text(e agent.Event, p NotifyPolicy) string {
	if e.Time.Before(n.started) || !p.wants(e) {
		return ""
	}
	text := audit.Key(e) + " used by " + audit.App(e)
	if e.Time.Sub(n.said[text]) < notifyEvery {
		return ""
	}
	if n.said == nil || len(n.said) > activityMax {
		n.said = map[string]time.Time{}
	}
	n.said[text] = e.Time
	return text
}

// certNotice is how long before a certificate expires that is said.
const certNotice = 15 * time.Minute

// certNotifier says when certificates are about to expire, once for each.
type certNotifier struct{ said map[string]bool }

// texts is what to say about the certificates among keys at now.
func (n *certNotifier) texts(keys []*sshagent.Key, now time.Time) []string {
	var out []string
	for _, k := range keys {
		cert := agent.CertOf(k)
		if cert == nil || n.said[string(k.Blob)] {
			continue
		}
		end := agent.CertExpiry(cert)
		if end.IsZero() || !now.Before(end) || end.Sub(now) > certNotice {
			continue
		}
		if n.said == nil {
			n.said = map[string]bool{}
		}
		n.said[string(k.Blob)] = true
		name := k.Comment
		if name == "" {
			name = agent.KeyFingerprint(k)
		}
		out = append(out, "The certificate of "+audit.Clean(name)+" expires in "+agent.ShortDuration(end.Sub(now))+".")
	}
	return out
}

// activityLayout places the Activity page in body: the filter and the log
// file's button over the list, and the notification settings under it.
func activityLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	k := &cardKit{out: out, m: m, x: body.x, w: body.w, y: body.y}

	bw := k.nat(idActOpenLog, 120)
	out[idActOpenLog] = box{body.x + body.w - bw, body.y, bw, btnH}
	lw := k.nat(idActFilterLabel, 40)
	out[idActFilterLabel] = box{body.x, body.y + (btnH-s(lyLabelH))/2, lw, s(lyLabelH)}
	ex := body.x + lw + gap
	out[idActFilter] = box{ex, body.y + (btnH-s(lyFieldH))/2, min(s(320), max(body.x+body.w-bw-gap-ex, 0)), s(lyFieldH)}

	bottom := body.y + body.h
	out[idActNotifyCert] = box{body.x, bottom - s(24), body.w, s(24)}
	out[idActNotifyMarked] = box{body.x, bottom - s(48), body.w, s(24)}
	out[idActNotify] = box{body.x, bottom - s(72), body.w, s(24)}
	// What is asked before a key is used, in a row over them.
	askY := bottom - s(72) - gap - btnH
	gw := k.nat(idActGrants, 90)
	out[idActGrants] = box{body.x + body.w - gw, askY, gw, btnH}
	alw, acw := min(k.nat(idActAskLabel, 150), s(170)), s(160)
	out[idActAskLabel] = box{body.x, askY + (btnH-s(lyLabelH))/2, alw, s(lyLabelH)}
	out[idActAsk] = box{body.x + alw + gap, askY + (btnH-s(lyFieldH))/2, acw, s(160)}
	hx := body.x + alw + acw + 2*gap
	out[idActAskHello] = box{hx, askY + (btnH-s(24))/2, max(body.x+body.w-gw-gap-hx, 0), s(24)}
	listY := body.y + btnH + gap
	out[idActList] = box{body.x, listY, body.w, max(askY-gap-listY, 0)}
}

// activityTemplate is the Activity page's controls, hidden until its tab is
// chosen, in reading order.
func activityTemplate(btn func(uint16, string) dlgItem, label func(uint16, uint32, string) dlgItem) []dlgItem {
	check := func(id uint16, text string) dlgItem {
		return dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: id, class: classButton, text: text}
	}
	return []dlgItem{
		label(idActFilterLabel, 0, "Filter"),
		{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: idActFilter, class: classEdit},
		btn(idActOpenLog, "Open log file"),
		{style: wsChild | wsTabStop | wsBorder | lvsReport | lvsSingleSel | lvsShowSelAlway | lvsNoSortHeader, id: idActList, className: classListView, text: "Activity"},
		label(idActAskLabel, ssEndEllipsis, "Ask before a key is used"),
		{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idActAsk, class: classComboBox},
		check(idActAskHello, "Verify with Windows Hello"),
		btn(idActGrants, "Allowed…"),
		check(idActNotify, "Notify when a key is used"),
		check(idActNotifyMarked, "Only for keys marked “Notify when used” (right-click one on the Keys tab)"),
		check(idActNotifyCert, "Notify 15 minutes before a loaded key's certificate expires"),
	}
}
