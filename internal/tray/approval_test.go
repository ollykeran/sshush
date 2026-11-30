package tray

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
)

func TestApprovalTemplate(t *testing.T) {
	r := agent.ApprovalRequest{ID: "a", KeyFP: "SHA256:k", KeyComment: "work", Cacheable: true,
		Client: agent.Client{Via: agent.ViaPipe, Exe: `C:\Git\git.exe`, Parents: `C:\Code\Code.exe`}}
	text := func(r agent.ApprovalRequest, s agent.ApprovalState) string {
		return string(utf16.Decode(approvalTemplate(r, s)))
	}
	got := text(r, agent.ApprovalState{Remember: agent.Scope1h, Method: "hello"})
	for _, want := range []string{"git.exe asks to use work", "git.exe ← Code.exe", `C:\Git\git.exe`, "Allow 1 &hour", "Allow until", "&Also allow every other program to use this key (1 hour or until lock)", "Windows Hello"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	r.Cacheable = false
	if got := text(r, agent.ApprovalState{}); strings.Contains(got, "until &lock") || strings.Contains(got, "&Also allow") || !strings.Contains(got, "&Allow once") {
		t.Error("one not to be remembered offers to")
	}
	r.Cacheable, r.Via = true, agent.ViaForwarded
	if strings.Contains(text(r, agent.ApprovalState{}), "&Also allow") {
		t.Error("a forwarded one offers to allow any program")
	}
}

func TestApprovalAnswer(t *testing.T) {
	for id, want := range map[uint16]agent.ApprovalAnswer{
		idApproveOnce:      {Allow: true, Scope: agent.ScopeOnce},
		idApproveTimed:     {Allow: true, Scope: agent.Scope15m, AllApps: true},
		idApproveUntilLock: {Allow: true, Scope: agent.ScopeUntilLock, AllApps: true},
		idCancel:           {},
	} {
		if got := approvalAnswer(id, agent.ScopeUntilLock, true); got != want {
			t.Errorf("%d: %+v", id, got)
		}
	}
}

func TestApprovalQueue(t *testing.T) {
	var q approvalQueue
	if _, _, ok := q.next(); ok {
		t.Error("something waits at first")
	}
	s := agent.ApprovalState{Pending: []agent.ApprovalRequest{{ID: "v", Verifying: true}, {ID: "a"}, {ID: "b"}}}
	q.set(s)
	if r, _, ok := q.next(); !ok || r.ID != "a" || !q.waits("a") || q.waits("v") {
		t.Errorf("next %+v", r)
	}
	q.answer("a")
	q.set(s) // the agent has not heard yet
	if r, _, _ := q.next(); r.ID != "b" {
		t.Errorf("after an answer: %+v", r)
	}
	q.set(agent.ApprovalState{})
	if q.waits("b") || len(q.answered) != 0 {
		t.Error("kept what no longer waits")
	}
}

// TestApprovalRowsStandApart checks that what comes from outside is in a
// control of its own, so that it cannot pass for a row the dialog made.
func TestApprovalRowsStandApart(t *testing.T) {
	padded := `C:\x` + strings.Repeat(" ", 300) + "For: github.com.exe"
	r := agent.ApprovalRequest{KeyFP: "SHA256:k", KeyComment: padded, Host: "a\nFor: b", Client: agent.Client{Via: agent.ViaPipe, Exe: padded}}
	_, _, ids, classes, texts, _ := readTemplateNames(t, approvalTemplate(r, agent.ApprovalState{}))
	for i, f := range approval.Fields(r) {
		at := slices.Index(ids, approveLabel(i))
		if at < 0 || texts[at] != f.Label || ids[at+1] != approveValue(i) || texts[at+1] != f.Value {
			t.Fatalf("row %d is not %q and its value", i, f.Label)
		}
		if edit := classes[at+1] == classEdit; edit != approvalScrolls(f.Value) {
			t.Errorf("%s: a field that scrolls is %v", f.Label, edit)
		}
		if strings.Contains(f.Value, "\n") {
			t.Errorf("%s has lines", f.Label)
		}
	}
	if h := approvalHeading(r); strings.Contains(h, "  ") || utf8.RuneCountInString(h) > 2*approvalNameRunes+len(" asks to use ") {
		t.Errorf("heading %q", h)
	}
}

// TestApprovalSaysWhatIsSo checks what is said of when the agent asks, and for
// how long an answer holds, against what it does.
func TestApprovalSaysWhatIsSo(t *testing.T) {
	for mode, want := range map[string]string{
		"":                    "Asks only if a key requires it.",
		approval.ModeOff:      "Asks only if a key requires it.",
		approval.ModeNewApp:   "Asks when a program first uses a key.",
		approval.ModeEveryUse: "Asks every time a key is used.",
		"unreadable":          "Could not read this setting.",
	} {
		if got := approvalCaption(mode); got != want {
			t.Errorf("caption of %q: %q", mode, got)
		}
	}
	if got := grantsText(nil); got != "No approvals are remembered." {
		t.Errorf("no grants: %q", got)
	}
	for _, g := range []agent.Grant{{KeyComment: "work"}, {KeyComment: "work", Expires: time.Now().Add(time.Hour)}} {
		if got := grantsText([]agent.Grant{g}); !strings.Contains(got, "lock, user switch or sleep") {
			t.Errorf("grant: %q", got)
		}
	}
	_, _, _, _, texts, _ := readTemplateNames(t, approvalTemplate(agent.ApprovalRequest{Cacheable: true}, agent.ApprovalState{}))
	if all := strings.Join(texts, " "); !strings.Contains(all, "locks or stops, Windows locks, you switch user or the PC sleeps") {
		t.Errorf("the dialog does not say when an answer ends: %q", all)
	}
}

func TestApprovalLayout(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		for name, values := range map[string][]int{"short": {18, 18, 18}, "wrapped": {18, 72, 18, 36, 18, 54, 72}, "scrolls": {0, 18, 18, 18, 18, 0, 0}} {
			for _, check := range []bool{false, true} {
				m := approvalMetrics{dpi: dpi, labelW: scale(110, dpi), heading: scale(36, dpi), foot: scale(36, dpi), lineH: scale(18, dpi),
					check: check, buttons: []uint16{idApproveOnce, idApproveTimed, idApproveUntilLock, idCancel}}
				for _, v := range values {
					m.values = append(m.values, scale(v, dpi))
				}
				boxes, h := approvalLayout(m)
				for a, ba := range boxes {
					if ba.x < 0 || ba.y < 0 || ba.x+ba.w > scale(apWidth, dpi) || ba.y+ba.h > h {
						t.Errorf("%s at %d: %d is outside: %+v", name, dpi, a, ba)
					}
					for b, bb := range boxes {
						if a < b && overlaps(ba, bb) {
							t.Errorf("%s at %d: %d is over %d", name, dpi, a, b)
						}
					}
				}
				for i, v := range m.values {
					if boxes[approveValue(i)].h < max(v, m.lineH) {
						t.Errorf("%s at %d: row %d is cut off", name, dpi, i)
					}
				}
				if h > scale(680, dpi) {
					t.Errorf("%s at %d: %d high", name, dpi, h)
				}
			}
		}
	}
}
