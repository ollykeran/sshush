package tui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/clipboard"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/info"
)

// infoMsg is what there is to show.
type infoMsg struct {
	info info.Info
	err  error
}

// infoCopiedMsg is how copying the diagnostics went.
type infoCopiedMsg struct{ err error }

// InfoScreen is the Info tab: what runs, where everything is, and how the agent
// can be reached.
type InfoScreen struct {
	sk         *Skeleton
	configPath string
	socketPath string

	rows    []info.Row
	err     error
	copying bool
	note    string
	noteErr bool

	top           int
	width, height int
}

// NewInfoScreen creates an InfoScreen for the agent at socketPath.
func NewInfoScreen(sk *Skeleton, configPath, socketPath string) *InfoScreen {
	return &InfoScreen{sk: sk, configPath: configPath, socketPath: socketPath}
}

// Init implements tea.Model. Nothing is asked until the tab is shown.
func (s *InfoScreen) Init() tea.Cmd { return nil }

// Refresh finds out what there is to show. Skeleton calls it when the tab is
// shown.
func (s *InfoScreen) Refresh() tea.Cmd {
	s.note = ""
	return func() tea.Msg {
		i, err := s.gather()
		return infoMsg{i, err}
	}
}

func (s *InfoScreen) gather() (info.Info, error) {
	cfg, err := config.LoadConfig(s.configPath)
	if err != nil {
		return info.Info{}, err
	}
	return info.Gather(cfg, s.configPath, s.socketPath), nil
}

// copyDiagnostics puts what a bug report needs on the clipboard.
func (s *InfoScreen) copyDiagnostics() tea.Cmd {
	if s.copying {
		return nil
	}
	s.copying = true
	return func() tea.Msg {
		cfg, err := config.LoadConfig(s.configPath)
		if err != nil {
			return infoCopiedMsg{err}
		}
		// Nothing that uses a key or the network.
		o := doctor.Options{System: doctor.Local(s.configPath), Config: cfg, SocketPath: s.socketPath, ProcessEnv: true, Background: true}
		text, err := info.Diagnostics(info.Gather(cfg, s.configPath, s.socketPath), doctor.Run(context.Background(), o), o.System.Home())
		if err == nil {
			err = clipboard.Copy(text)
		}
		return infoCopiedMsg{err}
	}
}

// HandlesAsync implements AsyncMsgRouter.
func (s *InfoScreen) HandlesAsync(msg tea.Msg) bool {
	switch msg.(type) {
	case infoMsg, infoCopiedMsg:
		return true
	}
	return false
}

// Update implements tea.Model.
func (s *InfoScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.width, s.height = msg.Width, msg.Height
		s.scroll(0)
	case infoMsg:
		s.err = msg.err
		if msg.err == nil {
			s.rows = msg.info.Rows(time.Now())
		}
		s.scroll(0)
	case infoCopiedMsg:
		s.copying = false
		s.note, s.noteErr = "copied; look it over before you post it", false
		if msg.err != nil {
			s.note, s.noteErr = msg.err.Error(), true
		}
	case tea.KeyPressMsg:
		key := msg.String()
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
		case key == "c":
			return s, s.copyDiagnostics()
		}
	}
	return s, nil
}

func (s *InfoScreen) scroll(by int) {
	s.top = max(min(s.top+by, len(s.rows)-s.visible()), 0)
}

func (s *InfoScreen) visible() int {
	if s.height < 1 {
		return defaultViewHeight
	}
	return s.height
}

// View implements tea.Model.
func (s *InfoScreen) View() tea.View {
	w := s.width
	if w < 1 {
		w = defaultViewWidth
	}
	var lines []string
	if len(s.rows) > 0 {
		all := strings.Split(info.Text(s.rows, "\n"), "\n")
		for _, l := range all[min(s.top, len(all)):min(s.top+s.visible(), len(all))] {
			lines = append(lines, ansi.Truncate("  "+l, max(w-1, 1), "…"))
		}
	}
	for len(lines) < s.visible() {
		lines = append(lines, "")
	}
	return tea.NewView(strings.Join(lines, "\n"))
}

// HasModal implements Page.
func (s *InfoScreen) HasModal() bool { return false }

// HasActiveTextInput implements Page.
func (s *InfoScreen) HasActiveTextInput() bool { return false }

// StatusTextRaw implements Page.
func (s *InfoScreen) StatusTextRaw() (string, bool) {
	switch {
	case s.copying:
		return "gathering diagnostics...", false
	case s.err != nil:
		return s.err.Error(), true
	}
	return s.note, s.noteErr
}

// HelpEntries implements HelpProvider.
func (s *InfoScreen) HelpEntries() []string {
	st := s.sk.Styles()
	return []string{st.HelpRow("c", "copy diagnostics for a bug report")}
}
