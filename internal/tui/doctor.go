package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
)

// doctorFixTimeout bounds one fix, the user's answer to Windows' administrator
// prompt included.
const doctorFixTimeout = 5 * time.Minute

// doctorReportMsg is what the checks found.
type doctorReportMsg struct {
	report doctor.Report
	err    error
}

// doctorFixedMsg is how applying a fix went.
type doctorFixedMsg struct {
	title string
	err   error
}

// DoctorScreen is the Doctor tab: what keeps ssh from using sshush, and the
// fixes for it, each asked about before it is applied.
type DoctorScreen struct {
	sk         *Skeleton
	configPath string
	socketPath string

	report   doctor.Report
	loaded   bool
	running  bool
	err      error
	selected int
	// confirming is set while the selected finding's fix waits for a yes.
	confirming bool
	fixing     bool
	note       string
	noteErr    bool

	width, height int
}

// NewDoctorScreen creates a DoctorScreen for the agent at socketPath.
func NewDoctorScreen(sk *Skeleton, configPath, socketPath string) *DoctorScreen {
	return &DoctorScreen{sk: sk, configPath: configPath, socketPath: socketPath}
}

// Init implements tea.Model. Nothing is checked until the tab is shown.
func (s *DoctorScreen) Init() tea.Cmd { return nil }

// Refresh runs the checks, the first time the tab is shown. After that it is
// for the user to ask: some of them use a key, or the network.
func (s *DoctorScreen) Refresh() tea.Cmd {
	if s.loaded {
		return nil
	}
	return s.run()
}

func (s *DoctorScreen) options() (doctor.Options, error) {
	o := doctor.Options{System: doctor.Local(s.configPath), SocketPath: s.socketPath, ProcessEnv: true}
	cfg, err := config.LoadConfig(s.configPath)
	o.Config = cfg
	return o, err
}

func (s *DoctorScreen) run() tea.Cmd {
	if s.running || s.fixing {
		return nil
	}
	s.running = true
	return func() tea.Msg {
		o, err := s.options()
		if err != nil {
			return doctorReportMsg{err: err}
		}
		return doctorReportMsg{report: doctor.Run(context.Background(), o)}
	}
}

func (s *DoctorScreen) fix() tea.Cmd {
	f := s.report[s.selected]
	s.fixing = true
	sys := doctor.Local(s.configPath)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), doctorFixTimeout)
		defer cancel()
		return doctorFixedMsg{f.Title, doctor.Apply(ctx, sys, f)}
	}
}

// HandlesAsync implements AsyncMsgRouter.
func (s *DoctorScreen) HandlesAsync(msg tea.Msg) bool {
	switch msg.(type) {
	case doctorReportMsg, doctorFixedMsg:
		return true
	}
	return false
}

// Update implements tea.Model.
func (s *DoctorScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.width, s.height = msg.Width, msg.Height
	case doctorReportMsg:
		s.loaded, s.running = true, false
		s.report, s.err = msg.report, msg.err
		s.selected = max(min(s.selected, len(s.report)-1), 0)
		s.confirming = false
	case doctorFixedMsg:
		s.fixing = false
		s.note, s.noteErr = msg.title+": applied", false
		if msg.err != nil {
			s.note, s.noteErr = msg.title+": "+msg.err.Error(), !errors.Is(msg.err, doctor.ErrInWindow)
		}
		return s, s.run()
	case tea.KeyPressMsg:
		return s.handleKey(msg.String())
	}
	return s, nil
}

func (s *DoctorScreen) canFix() bool {
	return !s.running && !s.fixing && s.selected < len(s.report) && s.report[s.selected].Fix != nil
}

func (s *DoctorScreen) handleKey(key string) (tea.Model, tea.Cmd) {
	if s.confirming {
		s.confirming = false
		if key == "y" && s.canFix() {
			return s, s.fix()
		}
		return s, nil
	}
	switch {
	case KeyMatchesString(key, KeyQuit):
		return s, tea.Quit
	case KeyMatchesString(key, KeyUp):
		if s.selected == 0 {
			return s, navToTabBarCmd()
		}
		s.selected--
		s.note = ""
	case KeyMatchesString(key, KeyDown):
		s.selected = max(min(s.selected+1, len(s.report)-1), 0)
		s.note = ""
	case key == "enter":
		s.note = ""
		s.confirming = s.canFix()
	case key == "c":
		s.note = ""
		return s, s.run()
	}
	return s, nil
}

// doctorDetailLines is how many lines the selected finding takes.
const doctorDetailLines = 6

// View implements tea.Model.
func (s *DoctorScreen) View() tea.View {
	w, h := s.width, s.height
	if w < 1 {
		w = defaultViewWidth
	}
	if h < 1 {
		h = defaultViewHeight
	}
	st := s.sk.Styles()
	rows := max(h-doctorDetailLines-1, 1)
	top := max(s.selected-rows+1, 0)
	var lines []string
	for i := top; i < min(top+rows, len(s.report)); i++ {
		f := s.report[i]
		mark, paint := "✓", st.DimStyle
		switch f.Status {
		case doctor.Fail:
			mark, paint = "✗", st.ErrorStyle
		case doctor.Warn:
			mark, paint = "!", st.WarnStyle
		case doctor.Skip:
			mark = "-"
		}
		cursor := "  "
		if i == s.selected {
			cursor = "> "
		}
		text := ansi.Truncate(cursor+mark+" "+f.Title, w-2, "…")
		lines = append(lines, " "+paint.Inline(true).Render(text))
	}
	for len(lines) < rows {
		lines = append(lines, "")
	}
	if s.selected < len(s.report) {
		f := s.report[s.selected]
		detail := ansi.Wrap(f.Detail, max(w-4, 20), "")
		if f.Fix != nil {
			detail += "\n" + ansi.Wrap("Fix: "+fixText(f.Fix), max(w-4, 20), "")
		}
		more := strings.Split(detail, "\n")
		if len(more) > doctorDetailLines {
			more = append(more[:doctorDetailLines-1], "…")
		}
		lines = append(lines, "")
		for _, l := range more {
			lines = append(lines, "  "+l)
		}
	}
	return tea.NewView(strings.Join(lines, "\n"))
}

func fixText(f *doctor.Fix) string {
	if f.NeedsAdmin {
		return f.Describe + " (as administrator)"
	}
	return f.Describe
}

// HasModal implements Page: a fix being confirmed takes the keys.
func (s *DoctorScreen) HasModal() bool { return s.confirming }

// HasActiveTextInput implements Page.
func (s *DoctorScreen) HasActiveTextInput() bool { return false }

// StatusTextRaw implements Page.
func (s *DoctorScreen) StatusTextRaw() (string, bool) {
	switch {
	case s.fixing:
		return "applying the fix...", false
	case s.running:
		return "checking...", false
	case s.err != nil:
		return s.err.Error(), true
	case s.confirming:
		return "apply this fix? y / n", false
	case s.note != "":
		return s.note, s.noteErr
	case !s.loaded:
		return "", false
	}
	fails, warns := s.report.Count(doctor.Fail), s.report.Count(doctor.Warn)
	if s.canFix() {
		return fmt.Sprintf("%d failed, %d to look at; enter applies the fix", fails, warns), false
	}
	return fmt.Sprintf("%d failed, %d to look at", fails, warns), false
}

// HelpEntries implements HelpProvider.
func (s *DoctorScreen) HelpEntries() []string {
	st := s.sk.Styles()
	return []string{
		st.HelpRow("enter", "apply the selected fix"),
		st.HelpRow("c", "check again"),
	}
}
