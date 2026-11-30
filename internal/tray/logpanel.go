package tray

import (
	"fmt"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
)

// The log panel is a window docked to the main window's side that shows the
// agent's log as it is written, and sets how much is recorded. The Settings
// page sets that too, and whether the panel is shown. What it says and where
// it goes is worked out here, so it is tested on every OS; logpanel_windows.go
// only draws it.

// The panel's own item IDs, and those of its controls on the main window.
const (
	idPanelLevelLabel = 600 + iota
	idPanelLevel
	idPanelPause
	idPanelClear
	idPanelText

	idLogHeader
	idLogLevelLabel
	idLogLevel
	idLogShow
	idMainLogPanel
)

// logControls are the Settings page's Logging section.
var logControls = []uint16{idLogHeader, idLogLevelLabel, idLogLevel, idLogShow}

// Sizes at 96 DPI.
const (
	panelW    = 440
	panelMinW = 300
)

// logLevelChoice is one of the choices of how much the agent records.
type logLevelChoice struct{ level, label string }

var logLevelChoices = []logLevelChoice{
	{audit.LevelOff, "Off"},
	{audit.LevelInfo, "Info"},
	{audit.LevelList, "Info + listings"},
	{audit.LevelDebug, "Debug"},
}

// logLevelIndex is the choice for level, or Info's.
func logLevelIndex(level string) int {
	for i, c := range logLevelChoices {
		if c.level == level {
			return i
		}
	}
	return 1
}

// configLogLevel is the level cfg asks for, as one of the choices.
func configLogLevel(cfg config.LogConfig) string {
	if cfg.Level == audit.LevelInfo && cfg.ListRequests {
		return audit.LevelList
	}
	return cfg.Level
}

// panelLine is e as a line of the panel.
func panelLine(e agent.Event) string {
	parts := []string{e.Time.Local().Format("15:04:05"), requestLabel(e)}
	if key := audit.Key(e); key != "" {
		parts = append(parts, key)
	}
	if e.Op == agent.EventLogLevel {
		parts = append(parts, "→ "+audit.Clean(e.Detail))
	}
	parts = append(parts, "· "+audit.App(e))
	if e.PID != 0 {
		parts = append(parts, fmt.Sprintf("[%s %d]", e.Via, e.PID))
	} else {
		parts = append(parts, "["+audit.Clean(e.Via)+"]")
	}
	if e.Result == agent.ResultFailed {
		parts = append(parts, "FAILED "+audit.Clean(e.Err))
	}
	if e.Duration >= time.Millisecond {
		parts = append(parts, e.Duration.Round(time.Millisecond).String())
	}
	return strings.Join(parts, " ")
}

// panelText is the panel's text, oldest first, for events given newest first,
// and where its last line starts, in UTF-16 units. Events up to cleared are
// left out.
func panelText(events []agent.Event, cleared time.Time) (text string, last int) {
	var lines []string
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Time.After(cleared) {
			lines = append(lines, panelLine(events[i]))
		}
	}
	text = strings.Join(lines, "\r\n")
	head := text[:strings.LastIndex(text, "\n")+1]
	for _, r := range head {
		last++
		if r > 0xFFFF {
			last++
		}
	}
	return text, last
}

// rect is a rectangle on the screen.
type rect struct{ left, top, right, bottom int }

// panelBeside is a panel width wide at main's right, as high as it.
func panelBeside(main rect, width int) rect {
	return rect{main.right, main.top, main.right + width, main.bottom}
}

// panelRoom makes room at main's right for a panel width wide, on a screen
// whose usable part is work, and returns where main goes and the panel's
// width. Main moves left; when that is not enough the panel narrows, down to
// minPanel, and then main does, down to minMain. Where both fit already, main
// stays as it is.
func panelRoom(main, work rect, width, minMain, minPanel int) (rect, int) {
	across := work.right - work.left
	mw, h := main.right-main.left, main.bottom-main.top
	width = min(width, max(across-mw, min(width, minPanel)))
	mw = min(mw, max(across-width, min(mw, minMain)))
	if main.left < work.left || main.left+mw+width > work.right {
		main.left = max(min(main.left, work.right-width-mw), work.left)
	}
	main.right = main.left + mw
	if main.top < work.top || main.bottom > work.bottom {
		h = min(h, work.bottom-work.top)
		main.top = max(min(main.top, work.bottom-h), work.top)
	}
	main.bottom = main.top + h
	return main, width
}

// panelLayout places the panel's controls in a cw by ch client area.
func panelLayout(cw, ch, dpi int) map[uint16]box {
	s := func(v int) int { return scale(v, dpi) }
	m, gap, h := s(8), s(lyGap), s(lyFieldH)
	out := map[uint16]box{}
	label := func(y, h int) int { return y + (h-s(lyLabelH))/2 }
	out[idPanelLevelLabel] = box{m, label(m, h), s(36), s(lyLabelH)}
	out[idPanelLevel] = box{m + s(40), m, s(102), s(180)} // open, its list
	x := cw - m - s(56)
	out[idPanelClear] = box{x, m, s(56), h}
	out[idPanelPause] = box{x - gap - s(58), m, s(58), h}
	top := m + h + gap
	out[idPanelText] = box{m, top, max(cw-2*m, 0), max(ch-top-m, 0)}
	return out
}

// panelTemplate is the panel: a tool window's title bar, and its controls.
func panelTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	items := []dlgItem{
		{style: wsChild | wsVisible, id: idPanelLevelLabel, class: classStatic, text: "&Level"},
		{style: stop | wsVScroll | cbsDropDownList, id: idPanelLevel, class: classComboBox},
		{style: stop | bsAutoCheckbox, id: idPanelPause, class: classButton, text: "&Pause"},
		{style: stop, id: idPanelClear, class: classButton, text: "&Clear"},
		{style: stop | esReadOnly | esMultiline | esAutoVScroll | esAutoHScroll | wsVScroll | wsHScroll, exStyle: wsExClientEdge, id: idPanelText, class: classEdit},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | wsThickFrame | wsClipChildren | dsSetFont)
	return buildTemplate(style, 220, 300, "sshush log", "Segoe UI", 9, items)
}

const wsHScroll = 0x00100000
