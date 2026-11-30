package tray

import (
	"strings"
	"sync"
	"time"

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
)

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
		foot = "An allowed program is not asked about again until that ends. " + foot
	}
	if s.Method == approval.MethodHello {
		foot += " Windows Hello verifies you next."
	}
	text := strings.Join(approval.Lines(r), "\n")
	items := []dlgItem{
		{style: wsChild | wsVisible | ssIcon | ssCenterImage, x: 10, y: 10, cx: 24, cy: 22, id: idApproveIcon, class: classStatic},
		{style: wsChild | wsVisible | ssNoPrefix, x: 42, y: 10, cx: 288, cy: 10, id: idError, class: classStatic, text: approvalHeading(r)},
		{style: wsChild | wsVisible | ssNoPrefix, x: 42, y: 26, cx: 288, cy: 76, id: idMessage, class: classStatic, text: text},
		{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: 120, cx: 320, cy: 18, id: idEdit, class: classStatic, text: foot},
	}
	button := func(id uint16, x int16, text string) dlgItem {
		return dlgItem{style: stop, x: x, y: 144, cx: 74, cy: 15, id: id, class: classButton, text: text}
	}
	if r.Cacheable {
		if r.Via != agent.ViaForwarded {
			items = append(items, dlgItem{style: stop | bsAutoCheckbox, x: 42, y: 104, cx: 288, cy: 12, id: idApproveAllApps, class: classButton, text: "For &any program on this PC"})
		}
		_, timed := timedScope(s.Remember)
		items = append(items, button(idApproveOnce, 10, "Allow &once"), button(idApproveTimed, 92, timed), button(idApproveUntilLock, 174, "Allow until &lock"))
	} else {
		items = append(items, button(idApproveOnce, 174, "&Allow once"))
	}
	deny := button(idCancel, 256, "&Deny")
	deny.style |= bsDefPush
	items = append(items, deny)
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 340, 168, "sshush", "Segoe UI", 9, items)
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
	return name + " asks to use " + approval.KeyName(r.KeyComment, r.KeyFP)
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
		return "No program may use a key without asking first."
	}
	lines := make([]string, len(grants))
	for i, g := range grants {
		lines[i] = approval.GrantLine(g)
	}
	return "These may use keys without asking:\n\n" + strings.Join(lines, "\n") + "\n\nRevoke all of them?"
}
