package tray

import (
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
)

// The approval dialog asks whether a program may use a key. What it says, and
// which request it is for, is worked out here, so it is tested on every OS;
// approval_windows.go only draws it.

// Approval dialog item IDs. Deny is idCancel, so that Esc denies.
const (
	idApproveOnce = 120 + iota
	idApproveTimed
	idApproveUntilLock
	idApproveAllApps
	idApproveIcon
	// The request's facts take two IDs each, from here on: a label's and a
	// value's. Nothing may follow this in the list.
	idApproveRows
)

// approvalEditRunes is how long a value may be to be shown whole. A longer one
// is in a field that scrolls, so that no value can push another, or the
// buttons, off the screen.
const approvalEditRunes = 120

// approvalNameRunes is how much of a name the heading has room for. The rows
// have all of it.
const approvalNameRunes = 48

// Sizes of the approval dialog at 96 DPI, beside those of layout.go.
const (
	apWidth     = 596
	apTextX     = 72
	apIcon      = 32
	apEditLines = 4
	apRowGap    = 4
	apButtonW   = 128
)

func approveLabel(i int) uint16 { return idApproveRows + uint16(2*i) }
func approveValue(i int) uint16 { return idApproveRows + uint16(2*i+1) }

// approvalMetrics is what approvalLayout needs to have measured, in pixels.
type approvalMetrics struct {
	dpi     int
	labelW  int   // the widest of the rows' labels
	heading int   // the heading's height at approvalTextWidth
	foot    int   // the height of the line over the buttons, at approvalFootWidth
	values  []int // each row's height at valueWidth; 0 for a field that scrolls
	lineH   int
	buttons []uint16
	check   bool
}

func approvalTextWidth(dpi int) int { return scale(apWidth-apTextX-lyMargin, dpi) }
func approvalFootWidth(dpi int) int { return scale(apWidth-2*lyMargin, dpi) }

// valueWidth is how wide the rows' values are.
func (m approvalMetrics) valueWidth() int {
	return approvalTextWidth(m.dpi) - m.labelW - scale(lyGap, m.dpi)
}

// approvalLayout places the dialog's controls and returns the height of its
// client area, which is scale(apWidth) wide. Labels and values are two
// columns: a value that wraps stays in its own.
func approvalLayout(m approvalMetrics) (map[uint16]box, int) {
	s := func(v int) int { return scale(v, m.dpi) }
	out := map[uint16]box{}
	x, w := s(apTextX), approvalTextWidth(m.dpi)
	y := s(lyMargin)
	out[idApproveIcon] = box{s(lyMargin) + s(8), y, s(apIcon), s(apIcon)}
	out[idError] = box{x, y, w, m.heading}
	y += max(m.heading, s(apIcon)) + s(lyGap)
	for i, h := range m.values {
		if h == 0 {
			h = apEditLines*m.lineH + s(6)
		}
		out[approveLabel(i)] = box{x, y, m.labelW, m.lineH}
		out[approveValue(i)] = box{x + m.labelW + s(lyGap), y, m.valueWidth(), h}
		y += h + s(apRowGap)
	}
	y += s(lyGap)
	if m.check {
		out[idApproveAllApps] = box{x, y, w, s(lyCheckH)}
		y += s(lyCheckH) + s(lyGap)
	}
	out[idEdit] = box{s(lyMargin), y, approvalFootWidth(m.dpi), m.foot}
	y += m.foot + s(lyGap)
	// Deny is last, at the right.
	for i, id := range m.buttons {
		right := s(apWidth) - s(lyMargin) - (len(m.buttons)-1-i)*(s(apButtonW)+s(lyGap))
		out[id] = box{right - s(apButtonW), y, s(apButtonW), s(lyButtonH)}
	}
	return out, y + s(lyButtonH) + s(lyMargin)
}

// approvalGuard is how long the dialog takes no answer after it comes up: a
// click or key already on its way was meant for something else.
const approvalGuard = 700 * time.Millisecond

// timedScope is the scope of the button that allows for a while, and its
// label.
func timedScope(remember string) (scope, label string) {
	if remember == agent.Scope1h {
		return agent.Scope1h, "Allow 1 &hour"
	}
	return agent.Scope15m, "Allow 15 &min"
}

// approvalTemplate lays out the dialog for r.
func approvalTemplate(r agent.ApprovalRequest, s agent.ApprovalState) []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	foot := "Denied if you do not answer within 30 seconds."
	if r.Cacheable {
		foot = "Allow once covers this request only. The other two end early if the agent locks or stops, Windows locks, you switch user or the PC sleeps. " + foot
	}
	if s.Method == approval.MethodHello {
		foot += " Windows Hello verifies you next."
	}
	items := []dlgItem{
		{style: wsChild | wsVisible | ssIcon | ssCenterImage, x: 10, y: 10, cx: 24, cy: 22, id: idApproveIcon, class: classStatic},
		{style: wsChild | wsVisible | ssNoPrefix, x: 42, y: 10, cx: 288, cy: 10, id: idError, class: classStatic, text: approvalHeading(r)},
	}
	for i, f := range approval.Fields(r) {
		value := dlgItem{style: wsChild | wsVisible | ssNoPrefix | ssEditControl, id: approveValue(i), class: classStatic, text: f.Value}
		if approvalScrolls(f.Value) {
			// Without ES_WANTRETURN: Enter is the default button's, Deny.
			value.style, value.class = stop|wsVScroll|esMultiline|esReadOnly, classEdit
		}
		items = append(items, dlgItem{style: wsChild | wsVisible | ssNoPrefix, id: approveLabel(i), class: classStatic, text: f.Label}, value)
	}
	footer := dlgItem{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: 120, cx: 320, cy: 18, id: idEdit, class: classStatic, text: foot}
	button := func(id uint16, x int16, text string) dlgItem {
		return dlgItem{style: stop, x: x, y: 144, cx: 74, cy: 15, id: id, class: classButton, text: text}
	}
	if r.Cacheable {
		if r.Via != agent.ViaForwarded {
			items = append(items, dlgItem{style: stop | bsAutoCheckbox, x: 42, y: 104, cx: 288, cy: 12, id: idApproveAllApps, class: classButton, text: approvalAllAppsLabel(s.Remember)})
		}
		_, timed := timedScope(s.Remember)
		items = append(items, footer, button(idApproveOnce, 10, "Allow &once"), button(idApproveTimed, 92, timed), button(idApproveUntilLock, 174, "Allow until &lock"))
	} else {
		items = append(items, footer, button(idApproveOnce, 174, "&Allow once"))
	}
	deny := button(idCancel, 256, "&Deny")
	deny.style |= bsDefPush
	items = append(items, deny)
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 340, 168, "sshush", "Segoe UI", 9, items)
}

func approvalScrolls(value string) bool { return utf8.RuneCountInString(value) > approvalEditRunes }

// approvalAllAppsLabel says which of the answers the check box is about: Allow
// once is for the one program whatever it says.
func approvalAllAppsLabel(remember string) string {
	_, timed := timedScope(remember)
	timed = strings.TrimPrefix(strings.ReplaceAll(timed, "&", ""), "Allow ")
	return "&Also allow every other program to use this key (" + timed + " or until lock)"
}

// approvalShort is a name as the heading has it: without the spaces that could
// make it look like more than a name, and no longer than there is room for.
func approvalShort(name string) string {
	r := []rune(strings.Join(strings.Fields(name), " "))
	if len(r) > approvalNameRunes {
		return string(r[:approvalNameRunes-1]) + "…"
	}
	return string(r)
}

// approvalHeading is the dialog's question.
func approvalHeading(r agent.ApprovalRequest) string {
	name := "A program"
	if chain := r.Chain(); len(chain) > 0 {
		name = approval.Program(agent.Client{Exe: r.Exe})
	}
	if r.Via == agent.ViaForwarded {
		name = "A host the agent is forwarded to"
	}
	return approvalShort(name) + " asks to use " + approvalShort(approval.KeyName(r.KeyComment, r.KeyFP))
}

// approvalAnswer is the answer the dialog's button id stands for.
func approvalAnswer(id uint16, remember string, allApps bool) agent.ApprovalAnswer {
	switch id {
	case idApproveOnce:
		return agent.ApprovalAnswer{Allow: true, Scope: agent.ScopeOnce}
	case idApproveTimed:
		scope, _ := timedScope(remember)
		return agent.ApprovalAnswer{Allow: true, Scope: scope, AllApps: allApps}
	case idApproveUntilLock:
		return agent.ApprovalAnswer{Allow: true, Scope: agent.ScopeUntilLock, AllApps: allApps}
	}
	return agent.ApprovalAnswer{}
}

// approvalQueue is the requests that wait, and which the user has answered.
// It is safe for concurrent use.
type approvalQueue struct {
	mu       sync.Mutex
	state    agent.ApprovalState
	answered map[string]bool
}

// set takes what the agent says waits.
func (q *approvalQueue) set(s agent.ApprovalState) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state = s
	kept := map[string]bool{}
	for _, r := range s.Pending {
		if q.answered[r.ID] {
			kept[r.ID] = true
		}
	}
	q.answered = kept
}

// next is the oldest request to ask about, and the state it is of.
func (q *approvalQueue) next() (agent.ApprovalRequest, agent.ApprovalState, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.state.Pending {
		if !q.answered[r.ID] && !r.Verifying {
			return r, q.state, true
		}
	}
	return agent.ApprovalRequest{}, q.state, false
}

// waits reports whether the request id still waits for an answer.
func (q *approvalQueue) waits(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range q.state.Pending {
		if r.ID == id {
			return !r.Verifying
		}
	}
	return false
}

// answer notes that the request id has been answered.
func (q *approvalQueue) answer(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.answered == nil {
		q.answered = map[string]bool{}
	}
	q.answered[id] = true
}

// approvalModes are the Activity page's choices for [approval].mode.
var approvalModes = []struct{ mode, label string }{
	{approval.ModeOff, "Never"},
	{approval.ModeNewApp, "For each new program"},
	{approval.ModeEveryUse, "Every time"},
}

// approvalCaption says what the mode means, on the Vault page. Whatever the
// mode, a key can say that it must be asked about.
func approvalCaption(mode string) string {
	switch mode {
	case approval.ModeNewApp:
		return "Asks when a program first uses a key."
	case approval.ModeEveryUse:
		return "Asks every time a key is used."
	case approval.ModeOff, "":
		return "Asks only if a key requires it."
	}
	return "Could not read this setting."
}

func approvalModeIndex(mode string) int {
	for i, m := range approvalModes {
		if m.mode == mode {
			return i
		}
	}
	return 0
}

// grantsText lists grants for a message box, and what it asks.
func grantsText(grants []agent.Grant) string {
	if len(grants) == 0 {
		return "No approvals are remembered."
	}
	lines := make([]string, len(grants))
	for i, g := range grants {
		lines[i] = approval.GrantLine(g)
	}
	return "These may use keys without asking:\n\n" + strings.Join(lines, "\n") + "\n\nRevoke all of them?"
}
