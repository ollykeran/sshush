package tray

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/vaultops"
)

const testSocket = `\\.\pipe\sshush-test-nobody`

// approvalRun is the approval dialog in use: the answers sent to the agent,
// the notifications shown, and the clock its guard goes by.
type approvalRun struct {
	t       *testing.T
	tray    *tray
	answers chan agent.ApprovalAnswer
	toasts  chan string
	clock   atomic.Int64
	fail    error // what sending an answer fails with
}

func newApprovals(t *testing.T) *approvalRun {
	t.Helper()
	a := &approvalRun{
		t:       t,
		tray:    &tray{env: vaultops.Env{SocketPath: testSocket}, approvalKick: make(chan struct{}, 1)},
		answers: make(chan agent.ApprovalAnswer, 10),
		toasts:  make(chan string, 10),
	}
	a.clock.Store(time.Now().UnixNano())
	stub(t, &approvalNow, func() time.Time { return time.Unix(0, a.clock.Load()) })
	stub(t, &osToast, func(text string) { a.toasts <- text })
	stub(t, &sendApproval, func(socket string, ans agent.ApprovalAnswer) error {
		if socket != testSocket {
			t.Errorf("answered %q", socket)
		}
		a.answers <- ans
		return a.fail
	})
	return a
}

func (a *approvalRun) pass(d time.Duration) { a.clock.Add(int64(d)) }

// start shows the dialog for what waits, as the tray does, until stop.
func (a *approvalRun) start(pending ...agent.ApprovalRequest) *uiThread {
	a.t.Helper()
	u := onDesktop(a.t, a.tray.answerApprovals)
	a.take(pending...)
	return u
}

func (a *approvalRun) take(pending ...agent.ApprovalRequest) {
	a.tray.takeApprovals(agent.ApprovalState{Remember: agent.Scope1h, Pending: pending})
}

// stop ends the tray's loop, which has to be idle.
func (a *approvalRun) stop(u *uiThread) {
	a.t.Helper()
	close(a.tray.approvalKick)
	u.wait()
}

// open is start, past the guard.
func (a *approvalRun) open(pending ...agent.ApprovalRequest) (*uiThread, *testDialog) {
	a.t.Helper()
	u := a.start(pending...)
	d := u.dialog()
	a.pass(approvalGuard)
	return u, d
}

func (a *approvalRun) answer() agent.ApprovalAnswer {
	a.t.Helper()
	select {
	case ans := <-a.answers:
		return ans
	case <-time.After(dialogTimeout):
		a.t.Fatal("no answer was sent")
		return agent.ApprovalAnswer{}
	}
}

// silent checks that nothing was sent to the agent, nor is about to be.
func (a *approvalRun) silent() {
	a.t.Helper()
	select {
	case ans := <-a.answers:
		a.t.Errorf("sent %+v", ans)
	case <-time.After(50 * time.Millisecond):
	}
}

func testRequest(id string) agent.ApprovalRequest {
	return agent.ApprovalRequest{ID: id, KeyFP: "SHA256:k", KeyComment: "work", Cacheable: true,
		Client: agent.Client{Via: agent.ViaPipe}}
}

// asUser has clicks taken for the user's, which no test's are.
func asUser(t *testing.T) {
	t.Helper()
	stub(t, &isUserInput, func(uintptr, uint16) bool { return true })
}

var allowButtons = []int{idApproveOnce, idApproveTimed, idApproveUntilLock}

// TestApprovalRefusesSentClicks is the one that uses the real userInput: no
// program may allow itself a key by working the dialog, as these tests do.
func TestApprovalRefusesSentClicks(t *testing.T) {
	for name, act := range map[string]func(*testDialog, int){
		"posted":  (*testDialog).post,
		"sent":    (*testDialog).click,
		"command": (*testDialog).command,
	} {
		for _, id := range allowButtons {
			t.Run(fmt.Sprintf("%s %d", name, id), func(t *testing.T) {
				a := newApprovals(t)
				u, d := a.open(testRequest("r"))
				act(d, id)
				u.until("the click is refused", func() bool { return strings.Contains(d.text(idEdit), "not taken as an answer") })
				d.stays()
				a.silent()
				d.click(idCancel)
				if ans := a.answer(); ans.Allow {
					t.Errorf("then allowed: %+v", ans)
				}
				a.stop(u)
			})
		}
	}
}

// A test's click fails all of userInput's checks, so the source's is tried here
// and the others in TestApprovalInput.
func TestInputIsUsers(t *testing.T) {
	for origin := uint32(0); origin < 8; origin++ {
		for _, known := range []bool{false, true} {
			// 1 is from a device and 4 from Windows; 2 is injected.
			want := known && (origin == 1 || origin == 4)
			if got := inputIsUsers(known, origin); got != want {
				t.Errorf("known %v, origin %d: %v", known, origin, got)
			}
		}
	}
}

func TestApprovalAllows(t *testing.T) {
	for _, all := range []bool{false, true} {
		for id, want := range map[int]agent.ApprovalAnswer{
			idApproveOnce:      {ID: "r", Allow: true, Scope: agent.ScopeOnce},
			idApproveTimed:     {ID: "r", Allow: true, Scope: agent.Scope1h, AllApps: all},
			idApproveUntilLock: {ID: "r", Allow: true, Scope: agent.ScopeUntilLock, AllApps: all},
		} {
			t.Run(fmt.Sprintf("%d all %v", id, all), func(t *testing.T) {
				asUser(t)
				a := newApprovals(t)
				u, d := a.open(testRequest("r"))
				if all {
					d.click(idApproveAllApps)
				}
				d.click(id)
				d.gone()
				if got := a.answer(); got != want {
					t.Errorf("sent %+v, want %+v", got, want)
				}
				a.stop(u)
			})
		}
	}
}

// Denying needs no proof that it is the user: it gives nothing away.
func TestApprovalDenies(t *testing.T) {
	for name, act := range map[string]func(*testDialog){
		"button": func(d *testDialog) { d.click(idCancel) },
		"esc":    (*testDialog).escape,
		"close":  (*testDialog).close,
	} {
		t.Run(name, func(t *testing.T) {
			a := newApprovals(t)
			u, d := a.open(testRequest("r"))
			act(d)
			d.gone()
			if got := a.answer(); got != (agent.ApprovalAnswer{ID: "r"}) {
				t.Errorf("sent %+v", got)
			}
			a.stop(u)
		})
	}
}

func TestApprovalGuard(t *testing.T) {
	for _, id := range append([]int{idCancel}, allowButtons...) {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			asUser(t)
			a := newApprovals(t)
			u := a.start(testRequest("r"))
			d := u.dialog()
			for _, wait := range []time.Duration{0, approvalGuard - time.Millisecond} {
				a.pass(wait)
				d.click(id)
				d.command(id)
				d.stays()
				a.silent()
			}
			a.pass(time.Millisecond)
			d.click(id)
			d.gone()
			if got := a.answer(); got.ID != "r" || got.Allow != (id != idCancel) {
				t.Errorf("sent %+v", got)
			}
			a.stop(u)
		})
	}
}

// Enter and Space must not allow anything before the user has read it.
func TestApprovalStartsAtDeny(t *testing.T) {
	a := newApprovals(t)
	u, d := a.open(testRequest("r"))
	if d.focus() != idCancel || d.defaultID() != idCancel {
		t.Errorf("focus on %d, default %d", d.focus(), d.defaultID())
	}
	if d.exStyle(d.hwnd)&wsExTopmost == 0 {
		t.Error("the dialog can be behind another window")
	}
	d.click(idCancel)
	a.answer()
	a.stop(u)
}

func TestApprovalGone(t *testing.T) {
	a := newApprovals(t)
	u, d := a.open(testRequest("r"))
	a.take(testRequest("r")) // still there
	d.stays()
	a.take()
	d.gone()
	a.silent()
	a.stop(u)
}

func TestApprovalButtons(t *testing.T) {
	once, forwarded := testRequest("r"), testRequest("r")
	once.Cacheable = false
	forwarded.Via = agent.ViaForwarded
	for name, tc := range map[string]struct {
		req       agent.ApprovalRequest
		keep, all bool
	}{
		"local":     {testRequest("r"), true, true},
		"forwarded": {forwarded, true, false},
		"once":      {once, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApprovals(t)
			u, d := a.open(tc.req)
			if !d.has(idApproveOnce) || d.has(idApproveTimed) != tc.keep || d.has(idApproveUntilLock) != tc.keep || d.has(idApproveAllApps) != tc.all {
				t.Errorf("shows the wrong controls: %s", d.describe())
			}
			if got := d.text(idError); got != approvalHeading(tc.req) {
				t.Errorf("heading %q", got)
			}
			d.click(idCancel)
			a.answer()
			a.stop(u)
		})
	}
}

func TestApprovalToasts(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"refused": {agent.ErrRefused, "could not be verified"},
		"failed":  {errors.New("the pipe broke"), "the pipe broke"},
		// It timed out, or another answered: there is nothing to say.
		"gone": {agent.ErrIdentityNotFound, ""},
		"fine": {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApprovals(t)
			a.fail = tc.err
			u, d := a.open(testRequest("r"))
			d.click(idCancel)
			a.answer()
			select {
			case got := <-a.toasts:
				if tc.want == "" || !strings.Contains(got, tc.want) {
					t.Errorf("said %q, want %q", got, tc.want)
				}
			case <-time.After(100 * time.Millisecond):
				if tc.want != "" {
					t.Error("said nothing")
				}
			}
			a.stop(u)
		})
	}
}

func TestApprovalOneAfterTheOther(t *testing.T) {
	asUser(t)
	a := newApprovals(t)
	u, first := a.open(testRequest("a"), testRequest("b"))
	first.click(idApproveOnce)
	first.gone()
	if got := a.answer(); got.ID != "a" || !got.Allow {
		t.Errorf("first: %+v", got)
	}
	second := u.dialog()
	second.click(idApproveOnce) // the guard is the second's own
	second.stays()
	a.silent()
	a.pass(approvalGuard)
	second.click(idCancel)
	second.gone()
	if got := a.answer(); got != (agent.ApprovalAnswer{ID: "b"}) {
		t.Errorf("second: %+v", got)
	}
	a.stop(u)
}

// What was ticked for one request must not be taken to be ticked for the next.
func TestApprovalForgetsTheLast(t *testing.T) {
	asUser(t)
	a := newApprovals(t)
	u, first := a.open(testRequest("a"), testRequest("b"))
	first.click(idApproveAllApps)
	first.click(idApproveUntilLock)
	first.gone()
	a.answer()
	second := u.dialog()
	a.pass(approvalGuard)
	second.click(idApproveUntilLock)
	second.gone()
	if got := a.answer(); got != (agent.ApprovalAnswer{ID: "b", Allow: true, Scope: agent.ScopeUntilLock}) {
		t.Errorf("second: %+v", got)
	}
	a.stop(u)
}

// Enter and Esc deny from a field that scrolls too, which takes keys itself.
func TestApprovalFieldDenies(t *testing.T) {
	for name, key := range map[string]uintptr{"enter": 0x0D, "esc": 0x1B} {
		t.Run(name, func(t *testing.T) {
			asUser(t)
			a := newApprovals(t)
			r := testRequest("r")
			r.KeyComment = strings.Repeat("long ", 60)
			u, d := a.open(r)
			edit := d.item(int(approveValue(0)))
			d.send(d.hwnd, wmNextDlgCtl, edit, 1)
			procPostMessageW.Call(edit, 0x0100, key, 1) // WM_KEYDOWN
			d.gone()
			if got := a.answer(); got != (agent.ApprovalAnswer{ID: "r"}) {
				t.Errorf("sent %+v", got)
			}
			a.stop(u)
		})
	}
}

// What the dialog says fits where it says it.
func TestApprovalFits(t *testing.T) {
	for name, r := range demoRequests() {
		t.Run(name, func(t *testing.T) {
			a := newApprovals(t)
			u, d := a.open(r)
			for i, f := range approval.Fields(r) {
				id := int(approveValue(i))
				var rc [4]int32
				procGetClientRect.Call(d.item(id), uintptr(unsafe.Pointer(&rc)))
				if need := textHeight(d.item(id), int(rc[2])); !approvalScrolls(f.Value) && need > int(rc[3]) {
					t.Errorf("%s needs %d, has %d", f.Label, need, rc[3])
				}
			}
			if d.focus() != idCancel {
				t.Errorf("focus on %d", d.focus())
			}
			d.click(idCancel)
			a.answer()
			a.stop(u)
		})
	}
}
