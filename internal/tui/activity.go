package tui

import (
	"context"
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
)

// activityWait is how long one request for new events is held open. Short of
// [agent.MaxEventWait], as a request outlives the TUI by as much.
const activityWait = 10 * time.Second

// activityRetry is how long the screen waits before asking again an agent
// that did not answer.
const activityRetry = 2 * time.Second

// activityMax is how many events the screen keeps.
const activityMax = 500

// activityMsg is the answer to a request for events. generation ties it to
// the visit to the tab that asked.
type activityMsg struct {
	generation int
	page       agent.EventPage
	err        error
}

// activityRetryMsg has the screen ask again.
type activityRetryMsg struct{ generation int }

// ActivityScreen is the Activity tab: what the agent was asked to do, newest
// first, kept up to date while it is shown.
type ActivityScreen struct {
	sk         *Skeleton
	socketPath string

	events []agent.Event // newest first
	run    string
	seq    uint64
	level  string
	loaded bool
	err    error

	// generation counts visits to the tab. One request is in flight at most
	// for the latest, and the answers to earlier ones are dropped.
	generation int
	cancel     context.CancelFunc

	top           int
	width, height int
}

// NewActivityScreen creates an ActivityScreen for the agent at socketPath.
func NewActivityScreen(sk *Skeleton, socketPath string) *ActivityScreen {
	return &ActivityScreen{sk: sk, socketPath: socketPath}
}

// Init implements tea.Model. Nothing is asked until the tab is shown.
func (s *ActivityScreen) Init() tea.Cmd { return nil }

// Refresh starts asking for events. Skeleton calls it when the tab is shown.
func (s *ActivityScreen) Refresh() tea.Cmd {
	s.generation++
	return s.ask(0)
}

// ask requests what was recorded after the last event the screen has.
func (s *ActivityScreen) ask(wait time.Duration) tea.Cmd {
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	generation, seq := s.generation, s.seq
	if wait == 0 {
		seq = 0 // without waiting, and from the start: it may have restarted
	}
	return func() tea.Msg {
		defer cancel()
		session, err := agent.Open(s.socketPath)
		if err != nil {
			return activityMsg{generation: generation, err: err}
		}
		defer session.Close()
		stop := context.AfterFunc(ctx, func() { _ = session.Close() })
		defer stop()
		page, err := session.Events(seq, wait)
		return activityMsg{generation: generation, page: page, err: err}
	}
}

// active reports whether the tab is the one shown.
func (s *ActivityScreen) active() bool {
	return s.sk.activeModel() == tea.Model(s)
}

// HandlesAsync implements AsyncMsgRouter: answers reach the screen whichever
// tab is shown, so that it can stop asking.
func (s *ActivityScreen) HandlesAsync(msg tea.Msg) bool {
	switch msg.(type) {
	case activityMsg, activityRetryMsg:
		return true
	}
	return false
}

// Update implements tea.Model.
func (s *ActivityScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.width, s.height = msg.Width, msg.Height
		s.scroll(0)
	case activityMsg:
		if msg.generation != s.generation || !s.active() {
			return s, nil
		}
		s.take(msg)
		switch {
		case audit.Unavailable(msg.err):
			return s, nil
		case msg.err != nil:
			generation := s.generation
			return s, tea.Tick(activityRetry, func(time.Time) tea.Msg { return activityRetryMsg{generation} })
		}
		return s, s.ask(activityWait)
	case activityRetryMsg:
		if msg.generation == s.generation && s.active() {
			return s, s.ask(0)
		}
	case tea.KeyPressMsg:
		return s.handleKey(msg.String())
	}
	return s, nil
}

// take adds an answer's events to those shown.
func (s *ActivityScreen) take(msg activityMsg) {
	s.loaded, s.err = true, msg.err
	if msg.err != nil {
		return
	}
	if msg.page.Run != s.run {
		s.run, s.seq, s.events = msg.page.Run, 0, nil
	}
	s.level = msg.page.Level
	added := 0
	for _, e := range msg.page.Events {
		if e.Seq > s.seq {
			s.events = append([]agent.Event{e}, s.events...)
			added++
		}
	}
	s.seq = msg.page.Last
	if len(s.events) > activityMax {
		s.events = s.events[:activityMax]
	}
	if s.top > 0 {
		s.scroll(added) // keep what is being read where it is
	}
}

func (s *ActivityScreen) handleKey(key string) (tea.Model, tea.Cmd) {
	switch {
	case KeyMatchesString(key, KeyQuit):
		return s, tea.Quit
	case KeyMatchesString(key, KeyUp):
		if s.top == 0 {
			return s, navToTabBarCmd()
		}
		s.scroll(-1)
	case KeyMatchesString(key, KeyDown):
		s.scroll(1)
	case key == "pgup":
		s.scroll(-s.visible())
	case key == "pgdown":
		s.scroll(s.visible())
	case key == "home" || key == "g":
		s.scroll(-len(s.events))
	case key == "end" || key == "G":
		s.scroll(len(s.events))
	}
	return s, nil
}

// visible is how many events there is room for, under the column titles.
func (s *ActivityScreen) visible() int {
	h := s.height
	if h < 1 {
		h = defaultViewHeight
	}
	return max(h-2, 1)
}

func (s *ActivityScreen) scroll(by int) {
	s.top = max(min(s.top+by, len(s.events)-s.visible()), 0)
}

// activityColumns are the widths of the columns in a view w wide: the time,
// what was asked, the program, the key, the host and the result.
func activityColumns(w int) [6]int {
	c := [6]int{14, 10, 0, 0, 0, 0}
	rest := max(w-c[0]-c[1]-2, 40)
	c[2], c[3], c[4] = rest*30/100, rest*25/100, rest*20/100
	c[5] = rest - c[2] - c[3] - c[4]
	return c
}

func activityRow(w int, cells [6]string) string {
	var b strings.Builder
	for i, width := range activityColumns(w) {
		text := ansi.Truncate(cells[i], max(width-1, 1), "…")
		b.WriteString(text + strings.Repeat(" ", max(width-ansi.StringWidth(text), 0)))
	}
	return b.String()
}

func activityCells(e agent.Event) [6]string {
	result := e.Result
	if e.Err != "" {
		result += ": " + audit.Clean(e.Err)
	}
	return [6]string{e.Time.Local().Format("02 Jan 15:04"), e.Op, audit.App(e), audit.Key(e), audit.Host(e), result}
}

// View implements tea.Model.
func (s *ActivityScreen) View() tea.View {
	w := s.width
	if w < 1 {
		w = defaultViewWidth
	}
	st := s.sk.Styles()
	lines := []string{" " + st.SectionTitleStyle.Inline(true).Render(activityRow(w-2, [6]string{"Time", "Request", "Program", "Key", "Host", "Result"}))}
	end := min(s.top+s.visible(), len(s.events))
	for _, e := range s.events[s.top:end] {
		row := activityRow(w-2, activityCells(e))
		if e.Result == agent.ResultFailed {
			row = st.ErrorStyle.Inline(true).Render(row)
		}
		lines = append(lines, " "+row)
	}
	return tea.NewView(strings.Join(lines, "\n"))
}

// HasModal implements Page.
func (s *ActivityScreen) HasModal() bool { return false }

// HasActiveTextInput implements Page.
func (s *ActivityScreen) HasActiveTextInput() bool { return false }

// StatusTextRaw implements Page.
func (s *ActivityScreen) StatusTextRaw() (string, bool) {
	switch {
	case !s.loaded:
		return "loading...", false
	case errors.Is(s.err, agent.ErrRefused):
		return "the agent does not show its log here", true
	case audit.Unavailable(s.err):
		return "the running agent keeps no log", true
	case s.err != nil:
		return "the agent is not answering", true
	case s.level == audit.LevelOff:
		return "the agent's log is off", true
	case len(s.events) == 0:
		return "nothing recorded since the agent started", false
	}
	return "newest first; 'sshush logs' has what is older", false
}

// HelpEntries implements HelpProvider.
func (s *ActivityScreen) HelpEntries() []string {
	st := s.sk.Styles()
	return []string{
		st.HelpRow("pgup/pgdn", "scroll a page"),
		st.HelpRow("g/G", "newest / oldest"),
	}
}
