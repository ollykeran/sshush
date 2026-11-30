package tray

import (
	"encoding/binary"
	"fmt"
	goruntime "runtime"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

// msg is the start of MSG.
type msg struct {
	hwnd    uintptr
	message uint32
}

var (
	procCreateDialogIndirect  = user32.NewProc("CreateDialogIndirectParamW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procIsDialogMessageW      = user32.NewProc("IsDialogMessageW")
	procIsChild               = user32.NewProc("IsChild")
	procSetWindowsHookExW     = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx   = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx        = user32.NewProc("CallNextHookEx")
	procMonitorFromWindow     = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW       = user32.NewProc("GetMonitorInfoW")
	procIsIconic              = user32.NewProc("IsIconic")
	procIsZoomed              = user32.NewProc("IsZoomed")
	procSetTimer              = user32.NewProc("SetTimer")
	procKillTimer             = user32.NewProc("KillTimer")
	procDwmGetWindowAttribute = dwmapi.NewProc("DwmGetWindowAttribute")
	panelDialogProc           uintptr
	panelHookProc             uintptr
)

// Not where they are declared: the procedures lead back to what uses these.
func init() {
	panelDialogProc = windows.NewCallback(panelProc)
	panelHookProc = windows.NewCallback(panelHook)
}

const (
	wmMove          = 0x0003
	wmTimer         = 0x0113
	wmExitSizeMove  = 0x0232
	wmMainPanel     = wmApp + 6 // show the log panel if it is to be shown
	emGetSel        = 0x00B0
	emScrollCaret   = 0x00B7
	swShowNA        = 8
	wmKeyFirst      = 0x0100
	wmKeyLast       = 0x0109
	whMsgFilter     = ^uintptr(0) // WH_MSGFILTER, -1
	msgfDialogBox   = 0
	dwmwaFrame      = 9 // DWMWA_EXTENDED_FRAME_BOUNDS
	monitorNearest  = 2
	panelTimer      = 1
	panelTimerMs    = 100
	panelShownValue = "LogPanel"
	panelWidthValue = "LogPanelWidth"
)

// logPanel is the open panel. It belongs to the main window's thread.
type logPanel struct {
	w       *mainWindow
	hwnd    uintptr
	hook    uintptr
	width   int // at 96 DPI
	cleared time.Time
	shown   string // the text in it
	// free is set once the user has moved or sized it: it then stays where it
	// was put until it is shown again. Until then it goes with the main window.
	free    bool
	placing bool // the main window is being moved to make room
	docked  rect // where it was last put
}

// panelWanted reports whether the panel is set to be shown.
func panelWanted() bool {
	b := loadSetting(panelShownValue)
	return len(b) == 1 && b[0] == 1
}

func setPanelWanted(on bool) { saveSetting(panelShownValue, []byte{byte(boolArg(on))}) }

// openLog shows the log panel, opening the main window if it is not.
func (t *tray) openLog() {
	setPanelWanted(true)
	t.openMain()
	if h := mainWindowHwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmMainPanel, 0, 0)
	}
}

// setPanel shows or hides the panel, and remembers which.
func (w *mainWindow) setPanel(on bool) {
	setPanelWanted(on)
	w.syncPanel()
}

// syncPanel makes the panel, and the controls that show it, what is set.
func (w *mainWindow) syncPanel() {
	on := panelWanted()
	switch {
	case on && w.panel == nil:
		if err := w.openPanel(); err != nil {
			w.setStatus(err.Error(), true)
		}
	case !on && w.panel != nil:
		procDestroyWindow.Call(w.panel.hwnd) // its WM_DESTROY lets go of it
	}
	label := "Show log"
	if w.panel != nil {
		label = "Hide log"
	}
	setText(control(w.hwnd, idMainLogPanel), label)
	procSendMessageW.Call(control(w.hwnd, idLogShow), bmSetCheck, boolArg(w.panel != nil), 0)
}

// openPanel makes the panel, owned by the main window, so that it stays above
// it and is minimized and closed with it.
func (w *mainWindow) openPanel() error {
	p := &logPanel{w: w, width: panelW}
	if b := loadSetting(panelWidthValue); len(b) == 4 {
		p.width = min(max(int(binary.LittleEndian.Uint32(b)), panelMinW), 4000)
	}
	w.panel = p
	words := panelTemplate()
	tmpl := make([]uint32, (len(words)+1)/2) // DWORD-aligned
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&tmpl[0])), len(words)), words)
	var module windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &module)
	h, _, err := procCreateDialogIndirect.Call(uintptr(module), uintptr(unsafe.Pointer(&tmpl[0])), w.hwnd, panelDialogProc, 0)
	goruntime.KeepAlive(tmpl)
	if h == 0 {
		w.panel = nil
		return fmt.Errorf("could not open the log panel: %w", err)
	}
	// The main window's loop is the dialog manager's, which does not know the
	// panel: the hook gives the panel its Tab, Esc and Alt keys.
	p.hook, _, _ = procSetWindowsHookExW.Call(whMsgFilter, panelHookProc, 0, uintptr(windows.GetCurrentThreadId()))
	p.makeRoom()
	p.dock()
	procShowWindow.Call(h, swShowNA)
	p.dock() // its borders are known only now
	p.fill()
	return nil
}

func panelHook(code, wParam, lParam uintptr) uintptr {
	if w := activeMain; code == msgfDialogBox && w != nil && w.panel != nil {
		m := *(**msg)(unsafe.Pointer(&lParam))
		child, _, _ := procIsChild.Call(w.panel.hwnd, m.hwnd)
		// Keys alone: a WM_PAINT taken here is never drawn, so it comes back
		// at once, for ever, and keeps timers from being heard.
		key := m.message >= wmKeyFirst && m.message <= wmKeyLast
		if key && (m.hwnd == w.panel.hwnd || child != 0) {
			if r, _, _ := procIsDialogMessageW.Call(w.panel.hwnd, lParam); r != 0 {
				return 1
			}
		}
	}
	r, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
	return r
}

func panelProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	if activeMain == nil || activeMain.panel == nil {
		return 0
	}
	p := activeMain.panel
	switch msg {
	case wmInitDialog:
		p.hwnd = hwnd
		fillLevels(control(hwnd, idPanelLevel))
		text := control(hwnd, idPanelText)
		procSendMessageW.Call(text, emSetLimitText, 0x7FFFFFFE, 0)
		procSendMessageW.Call(text, wmSetFont, p.w.ui.monoFont(), 0)
		setWindowIcons(hwnd)
		themeWindow(hwnd)
		p.w.showLevel()
		return 0 // no focus taken

	case wmSize:
		p.layout()

	case wmGetMinMaxInfo:
		mmi := *(**minMaxInfo)(unsafe.Pointer(&lParam))
		mmi.minTrackSize = [2]int32{int32(scale(panelMinW, p.w.ui.dpi)), int32(scale(200, p.w.ui.dpi))}

	case wmExitSizeMove:
		f := frameOf(hwnd)
		if f == p.docked {
			break // a click on the title bar
		}
		p.free = true
		if width := f.right - f.left; width != p.docked.right-p.docked.left {
			p.width = width * 96 / p.w.ui.dpi
			saveSetting(panelWidthValue, binary.LittleEndian.AppendUint32(nil, uint32(p.width)))
		}

	case wmTimer:
		procKillTimer.Call(hwnd, panelTimer)
		p.fill()

	case wmCtlColorStatic:
		if lParam == control(hwnd, idPanelText) {
			return fieldCtlColor(wParam)
		}
		return themedCtlColor(msg, wParam, false)

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit, wmCtlColorListBox:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		procUnhookWindowsHookEx.Call(p.hook)
		p.w.panel = nil

	case wmCommand:
		switch id, code := wParam&0xFFFF, (wParam>>16)&0xFFFF; {
		case id == idPanelLevel && code == cbnSelChange:
			p.w.levelSelected(control(hwnd, idPanelLevel))
		case id == idPanelPause && code == bnClicked:
			p.fill()
		case id == idPanelClear && code == bnClicked:
			p.cleared = time.Now()
			p.show("", 0)
		case id == idCancel: // Esc and the close button
			p.w.setPanel(false)
		default:
			return 0
		}
		return 1
	}
	return 0
}

// frameOf is where hwnd is on the screen as seen, without the invisible
// borders Windows counts in its rectangle.
func frameOf(hwnd uintptr) rect {
	var r [4]int32
	if hr, _, _ := procDwmGetWindowAttribute.Call(hwnd, dwmwaFrame, uintptr(unsafe.Pointer(&r)), unsafe.Sizeof(r)); hr != 0 {
		procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&r)))
	}
	return rect{int(r[0]), int(r[1]), int(r[2]), int(r[3])}
}

// makeRoom moves the main window so that the panel fits at its right. A
// maximized one is restored: there is nothing beside it.
func (p *logPanel) makeRoom() {
	main := p.w.hwnd
	if r, _, _ := procIsIconic.Call(main); r != 0 {
		return
	}
	var mi struct {
		size          uint32
		monitor, work [4]int32
		flags         uint32
	}
	mi.size = uint32(unsafe.Sizeof(mi))
	mon, _, _ := procMonitorFromWindow.Call(main, monitorNearest)
	if r, _, _ := procGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&mi))); r == 0 {
		return
	}
	work := rect{int(mi.work[0]), int(mi.work[1]), int(mi.work[2]), int(mi.work[3])}
	p.placing = true
	defer func() { p.placing = false }()
	if r, _, _ := procIsZoomed.Call(main); r != 0 {
		procShowWindow.Call(main, swShowNormal)
	}
	var wr [4]int32
	procGetWindowRect.Call(main, uintptr(unsafe.Pointer(&wr)))
	f, dpi := frameOf(main), p.w.ui.dpi
	mw, _ := mainMinSize(layoutMetrics{dpi: dpi})
	hidden := (int(wr[2]) - int(wr[0])) - (f.right - f.left) // its invisible borders
	to, width := panelRoom(f, work, scale(p.width, dpi), mw+int(p.w.frame[0])-hidden, scale(panelMinW, dpi))
	if to != f {
		placeFrame(main, to)
	}
	p.docked = panelBeside(frameOf(main), width)
}

// dock puts the panel at the main window's right, unless the user has put it
// elsewhere. A minimized window has no right side, and a maximized one none on
// the screen: beside those the panel stays where it is.
func (p *logPanel) dock() {
	if p.free || p.placing {
		return
	}
	for _, proc := range []*windows.LazyProc{procIsIconic, procIsZoomed} {
		if r, _, _ := proc.Call(p.w.hwnd); r != 0 {
			return
		}
	}
	width := p.docked.right - p.docked.left // what there was room for
	if width == 0 {
		width = scale(p.width, p.w.ui.dpi)
	}
	placeFrame(p.hwnd, panelBeside(frameOf(p.w.hwnd), width))
	p.docked = frameOf(p.hwnd)
}

// placeFrame puts what is seen of a window at to; the window is bigger by its
// invisible borders.
func placeFrame(hwnd uintptr, to rect) {
	var wr [4]int32
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr)))
	f := frameOf(hwnd)
	x, y := to.left-(f.left-int(wr[0])), to.top-(f.top-int(wr[1]))
	procSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y),
		uintptr(to.right+int(wr[2])-f.right-x), uintptr(to.bottom+int(wr[3])-f.bottom-y), swpNoZOrderActivate)
}

func (p *logPanel) layout() {
	var cr [4]int32
	procGetClientRect.Call(p.hwnd, uintptr(unsafe.Pointer(&cr)))
	for id, b := range panelLayout(int(cr[2]), int(cr[3]), p.w.ui.dpi) {
		procSetWindowPos.Call(control(p.hwnd, int(id)), 0, uintptr(b.x), uintptr(b.y), uintptr(b.w), uintptr(b.h), swpNoZOrderActivate)
	}
	procRedrawWindow.Call(p.hwnd, 0, 0, rdwInvalidate|rdwErase|rdwAllChildren)
}

// changed has the panel filled soon: at debug level events come in bursts.
func (p *logPanel) changed() { procSetTimer.Call(p.hwnd, panelTimer, panelTimerMs, 0) }

// fill shows what the log says now, unless it is paused or the user has
// selected some of it, as to copy it.
func (p *logPanel) fill() {
	if r, _, _ := procSendMessageW.Call(control(p.hwnd, idPanelPause), bmGetCheck, 0, 0); r == 1 {
		return
	}
	var start, end uint32
	procSendMessageW.Call(control(p.hwnd, idPanelText), emGetSel, uintptr(unsafe.Pointer(&start)), uintptr(unsafe.Pointer(&end)))
	if start != end {
		return
	}
	events, _ := p.w.t.activity.matching("")
	p.show(panelText(events, p.cleared))
}

// show puts text in the panel and scrolls to the line that starts at last.
func (p *logPanel) show(text string, last int) {
	if text == p.shown {
		return
	}
	p.shown = text
	h := control(p.hwnd, idPanelText)
	setText(h, text)
	procSendMessageW.Call(h, emSetSel, uintptr(last), uintptr(last))
	procSendMessageW.Call(h, emScrollCaret, 0, 0)
	procRedrawWindow.Call(h, 0, 0, rdwInvalidate|rdwErase)
}

// fillLevels fills a drop-down with the log levels.
func fillLevels(combo uintptr) {
	for _, c := range logLevelChoices {
		p, _ := windows.UTF16PtrFromString(c.label)
		procSendMessageW.Call(combo, cbAddString, 0, uintptr(unsafe.Pointer(p)))
	}
}

// logLevel is the level the agent records at now or, when it does not say,
// the one config asks for.
func (w *mainWindow) logLevel() string {
	if level := w.t.activity.recording(); level != "" && w.state.Reachable {
		return level
	}
	cfg, err := LoadConfig()
	if err != nil {
		return audit.LevelInfo
	}
	return configLogLevel(cfg.Log)
}

// showLevel selects the log level in both drop-downs.
func (w *mainWindow) showLevel() {
	combos := []uintptr{control(w.hwnd, idLogLevel)}
	if w.panel != nil {
		combos = append(combos, control(w.panel.hwnd, idPanelLevel))
	}
	i := logLevelIndex(w.logLevel())
	for _, h := range combos {
		procSendMessageW.Call(h, cbSetCurSel, uintptr(i), 0)
		procEnableWindow.Call(h, boolArg(!w.busy))
	}
}

// levelSelected sets the level chosen in combo: in config, for the next time
// the agent starts, and in the agent that runs now, without restarting it.
func (w *mainWindow) levelSelected(combo uintptr) {
	r, _, _ := procSendMessageW.Call(combo, cbGetCurSel, 0, 0)
	i := int(int32(r))
	if i < 0 || i >= len(logLevelChoices) || w.busy {
		w.showLevel()
		return
	}
	c, t := logLevelChoices[i], w.t
	running, managed := w.state.Reachable, w.state.Managed
	w.run("Changing the log level…", func() opResult {
		level, list := c.level, false
		if level == audit.LevelList {
			level, list = audit.LevelInfo, true
		}
		if err := config.WriteLogLevelToPath(runtime.ConfigPathDefault(), level, list); err != nil {
			return opResult{err: fmt.Errorf("could not save the log level: %w", err)}
		}
		if !running {
			return opResult{status: "Log level: " + c.label + ". It applies when the agent starts."}
		}
		s, err := agent.Open(t.environment().SocketPath)
		if err != nil {
			return opResult{err: fmt.Errorf("saved the log level, but the agent did not answer: %w", err)}
		}
		defer s.Close()
		switch err := s.SetLogLevel(c.level); {
		case audit.Unavailable(err) && managed:
			return opResult{status: "Saved. The running agent is older: restart it to log at " + c.label + "."}
		case audit.Unavailable(err):
			return opResult{status: "Saved, but the running agent is not one whose log sshush can set."}
		case err != nil:
			return opResult{err: fmt.Errorf("saved the log level, but could not set it in the agent: %w", err)}
		}
		t.activity.setRecording(c.level)
		return opResult{status: "Log level: " + c.label + "."}
	})
}
