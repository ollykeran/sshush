package tray

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/selftest"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/ollykeran/sshush/internal/version"
	"golang.org/x/sys/windows"
)

// The main window is a dialog that runs its own modal loop on a thread of its
// own, so the tray keeps working while it is open. It can be resized: the
// template creates its controls and mainLayout places them. Its list is a
// common-controls ListView. Every operation runs on another goroutine, which
// hands its result back with PostMessage, so a slow agent never freezes the
// window.
var (
	comctl32                 = windows.NewLazySystemDLL("comctl32.dll")
	procInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procShowWindow           = user32.NewProc("ShowWindow")
	procGetDlgCtrlID         = user32.NewProc("GetDlgCtrlID")
	procGetFocus             = user32.NewProc("GetFocus")
	procIsWindowEnabled      = user32.NewProc("IsWindowEnabled")
	procLoadImageW           = user32.NewProc("LoadImageW")
	procGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	procMessageBoxW          = user32.NewProc("MessageBoxW")
	procGetClientRect        = user32.NewProc("GetClientRect")
	procBeginDeferWindowPos  = user32.NewProc("BeginDeferWindowPos")
	procDeferWindowPos       = user32.NewProc("DeferWindowPos")
	procEndDeferWindowPos    = user32.NewProc("EndDeferWindowPos")
	procGetWindowPlacement   = user32.NewProc("GetWindowPlacement")
	procSetWindowPlacement   = user32.NewProc("SetWindowPlacement")
	procCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	procAppendMenuW          = user32.NewProc("AppendMenuW")
	procTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	procDestroyMenu          = user32.NewProc("DestroyMenu")
	procClientToScreen       = user32.NewProc("ClientToScreen")
	procGetKeyState          = user32.NewProc("GetKeyState")
	mainDialogProc           = windows.NewCallback(mainWindowProc)
	initCommonControls       sync.Once
)

const (
	wmSize              = 0x0005
	wmGetMinMaxInfo     = 0x0024
	wmContextMenu       = 0x007B
	wmSetIcon           = 0x0080
	wmNotify            = 0x004E
	wmNextDlgCtl        = 0x0028
	wmApp               = 0x8000
	wmMainDone          = wmApp + 1  // an operation finished; take mainWindow.result
	wmMainRefresh       = wmApp + 2  // the tray saw the agent change
	wmMainKey           = wmApp + 40 // another key was chosen over one with changes
	wmMainProbed        = wmApp + 4  // distroProbe found where a key came from
	wmMainTab           = wmApp + 23 // show mainWindow.wanted
	wmMainPage          = wmApp + 24 // show the page wParam
	wmMainConnections   = wmApp + 25 // what the Connections page lists changed
	bnClicked           = 0
	bmGetCheck          = 0x00F0
	bmSetCheck          = 0x00F1
	cbnSelChange        = 1
	cbAddString         = 0x0143
	cbGetCurSel         = 0x0147
	cbSetCurSel         = 0x014E
	swHide              = 0
	swShowNormal        = 1
	swMaximize          = 3
	swShow              = 5
	swRestore           = 9
	sizeMinimized       = 1
	iconSmall           = 0
	iconBig             = 1
	imageIcon           = 1
	smCxIcon            = 11
	smCxSmIcon          = 49
	iccListViewClasses  = 0x1
	lvmFirst            = 0x1000
	lvmDeleteAllItems   = lvmFirst + 9
	lvmGetNextItem      = lvmFirst + 12
	lvmGetItemRect      = lvmFirst + 14
	lvmEnsureVisible    = lvmFirst + 19
	lvmGetColumnWidth   = lvmFirst + 29
	lvmSetColumnWidth   = lvmFirst + 30
	lvmSetItemState     = lvmFirst + 43
	lvmGetItemState     = lvmFirst + 44
	colorGrayText       = 17
	lvmSetExtendedStyle = lvmFirst + 54
	lvmInsertItemW      = lvmFirst + 77
	lvmInsertColumnW    = lvmFirst + 97
	lvmSetItemTextW     = lvmFirst + 116
	lvsExFullRowSelect  = 0x20
	lvsExDoubleBuffer   = 0x10000
	lvifText            = 0x1
	lvcfWidth           = 0x2
	lvcfText            = 0x4
	lvniSelected        = 0x2
	lvisFocused         = 0x1
	lvisSelected        = 0x2
	lvirSelectBounds    = 3
	lvscwAutosizeHeader = ^uintptr(1) // -2
	lvnItemChanged      = 0xFFFFFF9B  // LVN_FIRST - 1, as the uint32 NMHDR.code holds it
	lvnKeyDown          = 0xFFFFFF65  // LVN_FIRST - 55
	nmDblClk            = 0xFFFFFFFD  // NM_FIRST - 3
	vkControl           = 0x11
	vkDelete            = 0x2E
	vkF2                = 0x71
	vkF5                = 0x74
	mbYesNo             = 0x4
	mbDefButton2        = 0x100
	idYes               = 6
	mfString            = 0x0000
	mfGrayed            = 0x0001
	mfSeparator         = 0x0800
	tpmRightButton      = 0x0002
	tpmReturnCmd        = 0x0100
	swpNoZOrderActivate = 0x0004 | 0x0010 // NOZORDER, NOACTIVATE
	defaultClientW      = 940             // the first open, at 96 DPI: a fingerprint fits
	defaultClientH      = 600
	placementValue      = "MainWindow"
	windowPlacementSize = 44 // sizeof(WINDOWPLACEMENT)
)

// initCommonControlsEx is INITCOMMONCONTROLSEX.
type initCommonControlsEx struct {
	size, icc uint32
}

// lvColumn is LVCOLUMNW.
type lvColumn struct {
	mask      uint32
	fmt       int32
	cx        int32
	text      *uint16
	textMax   int32
	subItem   int32
	image     int32
	order     int32
	cxMin     int32
	cxDefault int32
	cxIdeal   int32
}

// lvItem is LVITEMW.
type lvItem struct {
	mask      uint32
	item      int32
	subItem   int32
	state     uint32
	stateMask uint32
	text      *uint16
	textMax   int32
	image     int32
	lParam    uintptr
	indent    int32
	groupID   int32
	columns   uint32
	puColumns *uint32
	piColFmt  *int32
	group     int32
}

// nmHdr is NMHDR, and nmLVKeyDown NMLVKEYDOWN.
type nmHdr struct {
	_      uintptr // hwndFrom
	idFrom uintptr
	code   uint32
}

type nmLVKeyDown struct {
	_    nmHdr
	vkey uint16
	_    uint32 // flags
}

// minMaxInfo is MINMAXINFO.
type minMaxInfo struct {
	_            [2]int32 // ptReserved
	_            [2]int32 // ptMaxSize
	_            [2]int32 // ptMaxPosition
	minTrackSize [2]int32
	_            [2]int32 // ptMaxTrackSize
}

// windowPlacement is WINDOWPLACEMENT.
type windowPlacement struct {
	length, flags, showCmd uint32
	minPosition            [2]int32
	maxPosition            [2]int32
	normalPosition         [4]int32
}

// mainWindowHwnd is the open main window, or 0. The tray reads it to bring
// the window forward rather than open a second, and to tell it to refresh.
var mainWindowHwnd atomic.Uintptr

// mainWindowOpen is set from the moment a window is asked for until it closes.
var mainWindowOpen atomic.Bool

// mainWindow is the open window's state. Fields other than mu and result
// belong to the window's thread.
type mainWindow struct {
	names   *accNames
	wanted  int  // the page of the tab last clicked
	leaving bool // whether to leave the Settings page is being asked
	t       *tray
	hwnd    uintptr
	state   MainState
	rows    []vaultops.IdentityView // what the list shows, in list order
	detail  DetailView
	// busy is set while something the user asked for runs: nothing else can
	// be asked for. A refresh nobody asked for sets only probing, so that it
	// takes nothing from under the user's hands.
	busy, probing bool
	// next is what was asked for while probing, and stale a refresh asked for
	// while one could not be had. Either starts when the window is free.
	next      *asked
	stale     bool
	filling   bool // the list's rows are being replaced, by us
	statusErr bool
	// actionErr is set while the status line has an error of something done,
	// rather than of the agent's state: no refresh takes it away.
	actionErr bool
	tone      Tone // the header's colour
	// restartPending is set when settings the agent reads at start were
	// saved while it ran, until it next starts.
	restartPending bool
	// wizardDue is set until the setup wizard has come up by itself.
	wizardDue bool
	ui        *uiCache
	// frame is how much bigger the window is than its client area.
	frame [2]int32
	// hidden holds the controls show has hidden.
	hidden map[uint16]bool
	// page is the page shown: pageKeys, pageVault or pageSettings.
	page  int
	vault VaultView
	// The details pane's view, what its fields say, whether they are being
	// filled, the field whose problem is shown, and what the line under them
	// is. asking is set while what becomes of that is being asked.
	keyView              int
	draft                detailDraft
	fillingDraft, asking bool
	draftShown           uint16
	draftLine            lineKind
	// lostFocus is the control that was greyed for an operation while it had
	// the focus.
	lostFocus int
	settings  settingsForm
	// The Settings page's category shown, what its list says of each, what it
	// has of [tray], and the approval mode config has.
	category  int
	catLabels [catConnect + 1]string
	app       appState
	askMode   string
	wsl       *wslState
	// probe finds the WSL distro of keys recorded without one.
	probe distroProbe
	// The Activity page: how many events its list shows, and the icons of
	// the programs in it, by path.
	activityShown int
	panel         *logPanel // the log panel, or nil when it is hidden
	appImages     uintptr
	appIcons      map[string]int32
	// profilesShown is what the header's list of profiles has, and mergeAsked
	// the conflict copies of the vault the user was asked about.
	profilesShown, mergeAsked []string
	// The Known hosts page: every entry, and those its list shows.
	knownAll, known []knownhosts.Entry
	hostsSort       hostsOrder // how the Known hosts list is sorted
	// connAll is what the Connections page lists, conns what of it matches
	// the filter, as shown; connNote is set while the status line says what
	// came of opening one.
	connAll, conns []connection
	connNote       bool

	mu     sync.Mutex
	result *opResult
}

// opResult is what an operation hands back to the window's thread.
type opResult struct {
	state  MainState
	status string // what the operation did, "" when it did nothing to report
	err    error
	// report, when set, is shown in a message box with reportFlags.
	report      string
	reportFlags uint32
	// onYes, when set, makes the report a question: the box gets Yes and No
	// buttons, and Yes calls onYes on the window's thread.
	onYes func()
	// after, when set, runs on the window's thread once the rest is shown.
	after func()
	// background marks a refresh nobody asked for, after the agent changed:
	// it leaves the last action's message unless the agent's state moved on.
	background bool
}

// asked is an operation the user asked for, and what they were looking at.
type asked struct {
	op    func() opResult
	key   string // the key then selected
	agent string // what the agent then was
}

// The main window's pages.
const (
	pageKeys = iota
	pageVault
	pageSettings
	pageActivity
	pageHosts
	pageConnections // last, as the numbers are kept in the registry
)

// pageValue is the registry value that remembers the page last shown.
const pageValue = "MainPage"

// activeMain is the window the dialog procedure serves; there is only one.
var activeMain *mainWindow

// openMain opens the main window, or brings the open one forward. It returns
// at once, so it can run on the tray's own thread.
func (t *tray) openMain() {
	if h := mainWindowHwnd.Load(); h != 0 {
		procShowWindow.Call(h, swRestore)
		procSetForegroundWindow.Call(h)
		return
	}
	if !mainWindowOpen.CompareAndSwap(false, true) {
		return // opening already
	}
	go func() {
		defer mainWindowOpen.Store(false)
		if err := showMainWindow(t); err != nil {
			showError(err.Error())
		}
	}()
}

// openMainAt opens the main window on page, or brings the open one forward
// showing it.
func (t *tray) openMainAt(page int) {
	if h := mainWindowHwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmMainPage, uintptr(page), 0)
		t.openMain()
		return
	}
	openingPage.Store(int32(page))
	t.openMain()
}

// openingPage is the page the main window is to open on, or -1 for the last.
var openingPage = func() *atomic.Int32 { var p atomic.Int32; p.Store(-1); return &p }()

// notifyConnections tells an open main window that what the Connections page
// lists has changed.
func notifyConnections() {
	if h := mainWindowHwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmMainConnections, 0, 0)
	}
}

// notifyMainWindow tells an open main window to look at the agent again.
func notifyMainWindow() {
	if h := mainWindowHwnd.Load(); h != 0 {
		procPostMessageW.Call(h, wmMainRefresh, 0, 0)
	}
}

// showMainWindow runs the window until the user closes it.
func showMainWindow(t *tray) error {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	initCommonControls.Do(func() {
		icc := initCommonControlsEx{icc: iccListViewClasses}
		icc.size = uint32(unsafe.Sizeof(icc))
		procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
	})

	activeMain = &mainWindow{t: t, hidden: map[uint16]bool{}}
	defer func() {
		if activeMain.ui != nil {
			activeMain.ui.release() // the dialog and its controls are gone
		}
		activeMain = nil
	}()

	r, e := runTemplate(0, mainTemplate(), mainDialogProc)
	mainWindowHwnd.Store(0)
	if r == -1 {
		return fmt.Errorf("could not open the sshush window: %w", e)
	}
	return nil
}

func mainWindowProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	w := activeMain
	if w == nil {
		return 0
	}
	switch msg {
	case wmInitDialog:
		w.hwnd = hwnd
		w.init()
		themeWindow(hwnd)
		mainWindowHwnd.Store(hwnd)
		procPostMessageW.Call(hwnd, wmMainPanel, 0, 0) // once this one is shown
		w.run("Asking the agent…", nil)
		procSetFocus.Call(control(hwnd, idMainList))
		return 0 // focus set here

	case wmSize:
		if wParam != sizeMinimized && w.ui != nil {
			w.layout()
			if w.panel != nil {
				w.panel.dock()
			}
		}
		return 0

	case wmMove:
		if w.panel != nil {
			w.panel.dock()
		}
		return 0

	case wmMainPanel:
		w.syncPanel()
		return 1

	case wmGetMinMaxInfo:
		if w.ui != nil {
			mw, mh := mainMinSize(layoutMetrics{dpi: w.ui.dpi})
			mmi := *(**minMaxInfo)(unsafe.Pointer(&lParam))
			mmi.minTrackSize = [2]int32{int32(mw) + w.frame[0], int32(mh) + w.frame[1]}
		}
		return 0

	case wmCtlColorStatic:
		switch lParam {
		case control(hwnd, idMainTabLine):
			return tabDividerBrush()
		case control(hwnd, idMainAgent):
			if pair, ok := toneColors[w.tone]; ok {
				return ctlColorText(msg, wParam, themeColor(pair, colorBtnText))
			}
		case control(hwnd, idMainSource), control(hwnd, idMainDetailSub), control(hwnd, idMainFpLabel),
			control(hwnd, idMainPubLabel), control(hwnd, idMainFromLabel), control(hwnd, idMainVersion),
			control(hwnd, idVaultSub), control(hwnd, idMainCertLabel):
			return ctlColorText(msg, wParam, themeColor(secondaryText, colorBtnText))
		case control(hwnd, idMainFp), control(hwnd, idMainPub), control(hwnd, idMainCert), control(hwnd, idWSLDetail):
			return fieldCtlColor(wParam)
		case control(hwnd, idKeyError):
			if w.draftLine == lineHint {
				return ctlColorText(msg, wParam, themeColor(secondaryText, colorBtnText))
			}
			return themedCtlColor(msg, wParam, w.draftLine == lineError)
		case control(hwnd, idMainStatus):
			return themedCtlColor(msg, wParam, w.statusErr)
		}
		if id, _, _ := procGetDlgCtrlID.Call(lParam); w.nowWrong(uint16(id)) {
			return themedCtlColor(msg, wParam, true)
		}
		if p := w.settingsProblemAt(lParam); p != nil {
			if p.Blocker {
				return themedCtlColor(msg, wParam, true)
			}
			return ctlColorText(msg, wParam, themeColor(warnText, colorBtnText))
		}
		if id, _, _ := procGetDlgCtrlID.Call(lParam); isVaultRowLabel(uint16(id)) || secondaryLabels[uint16(id)] || settingsCaptionIDs[uint16(id)] {
			return ctlColorText(msg, wParam, themeColor(secondaryText, colorBtnText))
		}
		return themedCtlColor(msg, wParam, false)

	case wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit, wmCtlColorListBox:
		return themedCtlColor(msg, wParam, false)

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		// The button icons are drawn in the theme's colours.
		old := w.ui.takeGlyphs()
		w.updateButtons()
		destroyImageLists(old)
		return 1

	case wmDestroy:
		w.savePlacement()
		saveSetting(pageValue, []byte{byte(w.page)})
		unthemeWindow(hwnd)
		w.names.release()
		return 0

	case wmContextMenu:
		if wParam == control(hwnd, idMainList) {
			w.contextMenu(lParam)
			return 1
		}
		return 0

	case wmNotify:
		hdr := *(**nmHdr)(unsafe.Pointer(&lParam))
		if hdr.code == nmCustomDraw && isTab(uint16(hdr.idFrom)) {
			return w.drawTab(lParam)
		}
		if hdr.code == nmCustomDraw && (hdr.idFrom == idActList || hdr.idFrom == idHostsList || hdr.idFrom == idCatList || hdr.idFrom == idConnList) {
			return w.customDraw(hwnd, lParam)
		}
		if hdr.idFrom == idConnList {
			return w.connectionsNotify(hdr.code, lParam)
		}
		if hdr.idFrom == idHostsList {
			return w.hostsNotify(hdr.code, lParam)
		}
		if hdr.idFrom == idCatList && hdr.code == lvnItemChanged {
			w.categoryChanged()
			return 0
		}
		if hdr.idFrom != idMainList {
			return 0
		}
		switch hdr.code {
		case nmCustomDraw:
			return w.customDraw(hwnd, lParam)
		case lvnItemChanged:
			switch {
			case w.filling:
			case w.draft.dirty() && w.selectedFp() != w.draft.fp:
				w.askKey() // not from within the list's notification
			case !w.busy:
				w.updateButtons()
			}
		case lvnKeyDown:
			w.listKey((*(**nmLVKeyDown)(unsafe.Pointer(&lParam))).vkey)
		case nmDblClk:
			w.toggleLoaded()
		}
		return 0

	case wmCommand:
		id, code := wParam&0xFFFF, (wParam>>16)&0xFFFF
		if id == idMainTheme {
			if code == cbnSelChange {
				w.themeSelected()
			}
			return 1
		}
		if id == idMainProfile {
			if code == cbnSelChange {
				w.profileSelected()
			}
			return 1
		}
		if id == idAutoLockIdle {
			if code == cbnSelChange {
				w.autoLockChanged()
			}
			return 1
		}
		if id == idLogLevel {
			if code == cbnSelChange {
				w.levelSelected(control(hwnd, idLogLevel))
			}
			return 1
		}
		if id == idMainFilter {
			if code == enChange {
				w.filterChanged()
			}
			return 1
		}
		if w.connectionsCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.hostsCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.activityCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.wslCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.nowCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.settingsCommand(uint16(id), uint16(code)) {
			return 1
		}
		if w.keyCommand(uint16(id), uint16(code)) {
			return 1
		}
		if code != bnClicked {
			return 0
		}
		if id == idOK { // Enter
			switch focus, _, _ := procGetFocus.Call(); focus {
			case control(hwnd, idMainList):
				w.toggleLoaded()
			case control(hwnd, idConnList), control(hwnd, idConnFilter):
				w.openConnection()
			}
			return 1
		}
		if w.command(uint16(id)) {
			return 1
		}
		return 0

	case wmDropFiles:
		w.dropped(wParam)
		return 1

	case wmMainDone:
		w.finish()
		return 1

	case wmMainRefresh:
		w.run("", nil)
		return 1

	case wmMainActivity:
		w.fillActivity(true)
		if w.page == pageConnections {
			w.fillConnections() // what was last used may have changed
		}
		w.showLevel()
		if w.panel != nil {
			w.panel.changed()
		}
		return 1

	case wmMainPage:
		w.selectPage(int(wParam))
		return 1

	case wmMainConnections:
		w.fillConnections()
		return 1

	case wmMainTab:
		if page := w.wanted; page >= 0 {
			w.wanted = -1 // for the second click's message
			w.selectPage(page)
		}
		return 1

	case wmWSLDone:
		w.wslDone()
		return 1

	case wmMainKey:
		w.keyChanged()
		return 1

	case wmMainProbed:
		w.updateButtons()
		return 1
	}
	return 0
}

// command runs what the button, or the context menu's item, id stands for:
// the menu's items carry their buttons' IDs.
func (w *mainWindow) command(id uint16) bool {
	switch id {
	case idCancel: // also Esc and the close button
		if w.leaveSettings() {
			w.leaveDetails(func() { procEndDialog.Call(w.hwnd, idCancel) })
		}
	case idMainAgentToggle:
		w.startOrStop()
	case idMainLock:
		w.lockOrUnlock()
	case idMainCreateVault:
		w.createVault()
	case idMainAdd:
		w.addMenu()
	case idMenuAddFile:
		w.add()
	case idMenuImportWindows:
		w.importWindowsAgent()
	case idMenuImportPageant:
		w.importPageant()
	case idMenuExportPPK:
		w.exportPPK()
	case idMainCreateKey:
		w.createKey()
	case idMainRemove:
		w.remove()
	case idMainLoad:
		w.toggleLoaded()
	case idMainRename:
		w.rename()
	case idMainCopyFp:
		w.copyFingerprint()
	case idMainCopyPub, idKeyCopy:
		w.copyPublicKey()
	case idMainAttachCert:
		w.attachCertificate()
	case idMainSelftest:
		w.selftest()
	case idMainAudit:
		w.audit()
	case idMenuRotate:
		w.rotate()
	case idMenuRotateFinish:
		w.finishRotation()
	case idMainInfo:
		w.infoWindow()
	case idMainDoctor:
		w.doctorWindow()
	case idSetWizard:
		w.wizard()
	case idMainRefresh:
		w.run("Asking the agent…", nil)
	case idMainStartup:
		w.startupToggled()
	case idMainTabKeys, idMainTabVault, idMainTabSettings, idMainTabActivity, idMainTabHosts, idMainTabConnections:
		// Later, and once: an arrow key clicks a tab twice, by giving it the
		// focus and then by choosing it.
		w.wanted = tabPage(id)
		procPostMessageW.Call(w.hwnd, wmMainTab, 0, 0)
	case idMenuDeploy:
		w.deploy()
	case idMenuGitHub:
		w.addToSite(forge.GitHub)
	case idMenuGitLab:
		w.addToSite(forge.GitLab)
	case idMenuSigning:
		w.useForSigning()
	case idMenuHosts:
		w.editHosts()
	case idMenuSSHHost:
		w.addSSHHost()
	case idMainLogPanel:
		w.setPanel(w.panel == nil)
	case idKeyMore:
		w.fromMenu(func(items []menuItem) uint16 { return w.dropMenu(idKeyMore, items) })
	case idVaultOpenFolder:
		w.showVaultInExplorer()
	case idMainOpenFrom:
		w.showKeyFileInExplorer()
	case idVaultCopyPath:
		w.copyVaultPath()
	case idVaultBackup:
		w.backupVault()
	case idVaultImport:
		w.importVault()
	case idMainRestart:
		w.restart()
	case idAutoLockSession, idAutoLockSleep:
		w.autoLockChanged()
	case idVaultHello, idVaultSignIn:
		w.helloToggled(id)
	case idVaultPasswd:
		w.changePassphrase()
	case idVaultRecovery:
		w.newRecoveryPhrase()
	default:
		return false
	}
	return true
}

// windowIcons are the program's icon at the sizes a window shows, loaded once
// and kept: a window that closes does not free its own.
var windowIcons = sync.OnceValue(func() map[uintptr]uintptr {
	icons := map[uintptr]uintptr{}
	var module windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &module)
	for _, size := range []struct{ which, metric uintptr }{{iconBig, smCxIcon}, {iconSmall, smCxSmIcon}} {
		px, _, _ := procGetSystemMetrics.Call(size.metric)
		// go-winres embeds the program's icon as resource 1.
		if icon, _, _ := procLoadImageW.Call(uintptr(module), 1, imageIcon, px, px, 0); icon != 0 {
			icons[size.which] = icon
		}
	}
	return icons
})

// setWindowIcons gives a window the program's icon.
func setWindowIcons(hwnd uintptr) {
	for which, icon := range windowIcons() {
		procSendMessageW.Call(hwnd, wmSetIcon, which, icon)
	}
}

// init sets the window's icon, fonts, the list's columns, the settings, and
// its size: where it was last closed, else a comfortable default.
func (w *mainWindow) init() {
	w.ui = newUICache(w.hwnd)
	procSendMessageW.Call(control(w.hwnd, idMainAgent), wmSetFont, w.ui.headerFont(), 0)
	procSendMessageW.Call(control(w.hwnd, idMainDetailTitle), wmSetFont, w.ui.titleFont(), 0)
	procSendMessageW.Call(control(w.hwnd, idVaultTitle), wmSetFont, w.ui.titleFont(), 0)
	for _, id := range sectionHeaders {
		procSendMessageW.Call(control(w.hwnd, int(id)), wmSetFont, w.ui.sectionFont(), 0)
	}
	procSendMessageW.Call(control(w.hwnd, idMainFp), wmSetFont, w.ui.monoFont(), 0)
	procSendMessageW.Call(control(w.hwnd, idMainPub), wmSetFont, w.ui.monoFont(), 0)

	setWindowIcons(w.hwnd)

	list := control(w.hwnd, idMainList)
	style := uintptr(lvsExFullRowSelect | lvsExDoubleBuffer)
	procSendMessageW.Call(list, lvmSetExtendedStyle, style, style)
	for i, name := range mainColumns {
		text, _ := windows.UTF16PtrFromString(name)
		col := lvColumn{mask: lvcfText | lvcfWidth, cx: 80, text: text}
		procSendMessageW.Call(list, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}

	combo := control(w.hwnd, idMainTheme)
	for i, c := range themeChoices {
		p, _ := windows.UTF16PtrFromString(c.label)
		procSendMessageW.Call(combo, cbAddString, 0, uintptr(unsafe.Pointer(p)))
		if c.choice == currentThemeChoice() {
			procSendMessageW.Call(combo, cbSetCurSel, uintptr(i), 0)
		}
	}
	procSendMessageW.Call(control(w.hwnd, idMainStartup), bmSetCheck, boolArg(startupEnabled()), 0)
	w.initAutoLock()
	w.initActivity()
	w.wsl = &wslState{}
	w.initSettings()
	w.initHosts()
	fillLevels(control(w.hwnd, idLogLevel))
	if b := loadSetting(pageValue); len(b) == 1 && b[0] <= pageConnections {
		w.page = int(b[0])
	}
	if p := openingPage.Swap(-1); p >= 0 {
		w.page = int(p)
	}
	w.initConnections()
	w.loadHosts()
	w.loadSettings()
	w.checkTab()
	w.names = newAccNames()
	// What they show has no room for what they copy.
	w.names.set(control(w.hwnd, idMainCopyFp), "Copy fingerprint")
	w.names.set(control(w.hwnd, idMainCopyPub), "Copy public key")
	w.names.set(control(w.hwnd, idKeyCopy), "Copy public key")
	w.names.set(control(w.hwnd, idKeyMore), "More about the key")
	// Their heading says the rest to who sees it.
	w.names.set(control(w.hwnd, idAutoLockSession), "Lock when Windows locks")
	w.names.set(control(w.hwnd, idAutoLockSleep), "Lock when the PC sleeps")
	w.names.set(control(w.hwnd, idAutoLockIdle), "Lock after no input")
	w.names.set(control(w.hwnd, idNoteOn), "Notify of: each use of a key")
	w.names.set(control(w.hwnd, idNoteMarked), "Notify of: only keys I choose")
	w.names.set(control(w.hwnd, idNoteCert), "Notify: 15 minutes before a certificate expires")
	w.names.live(control(w.hwnd, idMainStatus))
	w.names.live(control(w.hwnd, idKeyError))
	for id := range settingsCaptionIDs {
		w.names.live(control(w.hwnd, int(id)))
	}
	w.initDetails()
	w.wizardDue = wizardDue()
	procDragAcceptFiles.Call(w.hwnd, 1)
	setText(control(w.hwnd, idMainVersion), "sshush "+version.Version)

	var wr, cr [4]int32
	procGetWindowRect.Call(w.hwnd, uintptr(unsafe.Pointer(&wr)))
	procGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&cr)))
	w.frame = [2]int32{(wr[2] - wr[0]) - cr[2], (wr[3] - wr[1]) - cr[3]}
	if !w.restorePlacement() {
		cw, ch := scale(defaultClientW, w.ui.dpi), scale(defaultClientH, w.ui.dpi)
		ww, wh := int32(cw)+w.frame[0], int32(ch)+w.frame[1]
		// Centred where the template's centring put the smaller window.
		x, y := wr[0]-(ww-(wr[2]-wr[0]))/2, wr[1]-(wh-(wr[3]-wr[1]))/2
		procSetWindowPos.Call(w.hwnd, 0, uintptr(max(x, 0)), uintptr(max(y, 0)), uintptr(ww), uintptr(wh), swpNoZOrderActivate)
	}
	w.updateButtons()
}

// savePlacement remembers where the window is, and its size, for next time.
func (w *mainWindow) savePlacement() {
	wp := windowPlacement{length: windowPlacementSize}
	if r, _, _ := procGetWindowPlacement.Call(w.hwnd, uintptr(unsafe.Pointer(&wp))); r == 0 {
		return
	}
	saveSetting(placementValue, unsafe.Slice((*byte)(unsafe.Pointer(&wp)), windowPlacementSize))
}

// restorePlacement puts the window where it was last closed, reporting
// whether there was such a place. Windows moves it onto a screen if the one
// it was on has gone.
func (w *mainWindow) restorePlacement() bool {
	b := loadSetting(placementValue)
	if len(b) != windowPlacementSize {
		return false
	}
	var wp windowPlacement
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&wp)), windowPlacementSize), b)
	if wp.length != windowPlacementSize {
		return false
	}
	if wp.showCmd != swMaximize { // a maximized window opens maximized, anything else normal
		wp.showCmd = swShowNormal
	}
	r, _, _ := procSetWindowPlacement.Call(w.hwnd, uintptr(unsafe.Pointer(&wp)))
	return r != 0
}

// run marks the window busy, shows working, and runs op, then probes the
// agent, on another goroutine. A nil op only probes. finish takes the result.
// With neither it is a refresh nobody asked for, which leaves the window free;
// what is asked for meanwhile runs after it.
func (w *mainWindow) run(working string, op func() opResult) {
	background := op == nil && working == ""
	if w.busy || background && w.probing {
		w.stale = w.stale || background
		return
	}
	if background {
		w.probing = true
		w.start(nil, true)
		return
	}
	w.busy = true
	if working != "" {
		w.setStatus(working, false)
	}
	w.updateButtons()
	if w.probing {
		w.next = &asked{op: op, key: w.selectedFp(), agent: w.agentLine()}
		return
	}
	w.start(op, false)
}

// start runs op and then probes the agent, on another goroutine.
func (w *mainWindow) start(op func() opResult, background bool) {
	hwnd, t := w.hwnd, w.t
	go func() {
		res := opResult{}
		if op != nil {
			res = op()
			t.refresh() // the tray shows the change too
		}
		res.background = background
		// Read now, not before op: switching what the agent serves changes it.
		res.state = ProbeMain(t.environment())
		w.mu.Lock()
		w.result = &res
		w.mu.Unlock()
		procPostMessageW.Call(hwnd, wmMainDone, 0, 0)
	}()
}

// startNext runs what was asked for while the agent was being looked at,
// unless what it was asked of is not there any more.
func (w *mainWindow) startNext() {
	n := w.next
	w.next = nil
	if n.op != nil && (n.key != w.selectedFp() || n.agent != w.agentLine()) {
		w.start(func() opResult {
			return opResult{err: errors.New("the agent or its keys changed just then, so nothing was done; try again")}
		}, false)
		return
	}
	w.start(n.op, false)
}

// selectedFp is the selected key's fingerprint, or "".
func (w *mainWindow) selectedFp() string {
	if sel := w.selected(); sel != nil {
		return sel.Fingerprint
	}
	return ""
}

func (w *mainWindow) agentLine() string {
	return agentLine(w.state.Reachable, w.state.Managed, w.state.Backend)
}

// done is the opResult of an operation that did what it says, or failed.
func done(status string, err error) opResult {
	if err != nil {
		return opResult{err: err}
	}
	return opResult{status: status}
}

// finish shows the result run handed back.
func (w *mainWindow) finish() {
	w.mu.Lock()
	res := w.result
	w.result = nil
	w.mu.Unlock()
	if res == nil {
		return
	}
	keep, before := w.keepKey(), w.agentLine()
	w.state = res.state
	if w.state.Meta != nil {
		w.t.setMarks(w.state.Meta)
	}
	w.fillProfiles()
	w.fill(keep)
	if res.background {
		w.probing = false
	} else {
		w.busy = false
	}
	tone, icon := headerOf(w.state)
	w.tone = tone
	procSendMessageW.Call(control(w.hwnd, idMainStateIcon), stmSetIcon, w.ui.stateIcon(icon), 0)
	setText(control(w.hwnd, idMainAgent), w.agentLine())
	setText(control(w.hwnd, idMainSource), sourceLine(w.state))

	if w.t.lockNeedsRestart.Swap(false) {
		w.restartPending = true
	}
	if !w.state.Reachable {
		w.restartPending = false // it starts with the settings as they are
	}
	if w.next != nil {
		w.updateButtons()
		w.startNext() // its status stays
		return
	}
	text, isErr := w.status()
	keepErr := res.background && !isErr && w.actionErr && before == w.agentLine()
	switch {
	case keepErr:
		text, isErr = windowText(control(w.hwnd, idMainStatus)), true
	case res.background && !isErr && !w.statusErr && before == w.agentLine():
		text = windowText(control(w.hwnd, idMainStatus))
	case res.err != nil:
		text, isErr = oneLine(describeLine(res.err)), true
	case res.status != "" && !isErr:
		text = res.status
	}
	w.setStatus(text, isErr)
	w.actionErr = keepErr || res.err != nil
	w.updateButtons()
	w.giveFocusBack(res.background)
	if w.page == pageActivity && res.background && (!isErr || keepErr) {
		w.fillActivity(true) // its own status
	}
	switch {
	case res.report != "" && res.onYes != nil:
		if messageBoxOwned(w.hwnd, res.report, res.reportFlags|mbYesNo) == idYes {
			res.onYes()
		}
	case res.report != "":
		messageBoxOwned(w.hwnd, res.report, res.reportFlags)
	}
	if res.after != nil {
		res.after()
	}
	if w.stale && !w.busy && !w.probing {
		w.stale = false
		w.run("", nil)
	}
	w.offerMerge()
	if w.wizardDue {
		w.wizardDue = false
		procPostMessageW.Call(w.hwnd, wmCommand, idSetWizard, 0)
	}
}

// fill replaces the list's rows, selecting the key with fingerprint keep when
// it is still there, else the first.
func (w *mainWindow) fill(keep string) {
	w.filling = true
	defer func() { w.filling = false }()
	list := control(w.hwnd, idMainList)
	procSendMessageW.Call(list, lvmDeleteAllItems, 0, 0)
	w.rows = filterRows(w.state, w.state.Rows(), w.filter())
	w.rows = w.withDraftKey(w.rows)
	selected := -1
	for i, id := range w.rows {
		for col, text := range keyRow(w.state, id) {
			p, _ := windows.UTF16PtrFromString(text)
			item := lvItem{mask: lvifText, item: int32(i), subItem: int32(col), text: p}
			if col == 0 {
				procSendMessageW.Call(list, lvmInsertItemW, 0, uintptr(unsafe.Pointer(&item)))
			} else {
				procSendMessageW.Call(list, lvmSetItemTextW, uintptr(i), uintptr(unsafe.Pointer(&item)))
			}
		}
		if keep != "" && id.Fingerprint == keep {
			selected = i
		}
	}
	w.sizeColumns()
	if selected < 0 && len(w.rows) > 0 && !w.draft.dirty() {
		selected = 0
	}
	if selected >= 0 {
		item := lvItem{state: lvisSelected | lvisFocused, stateMask: lvisSelected | lvisFocused}
		procSendMessageW.Call(list, lvmSetItemState, uintptr(selected), uintptr(unsafe.Pointer(&item)))
		procSendMessageW.Call(list, lvmEnsureVisible, uintptr(selected), 0)
	}
}

// sizeColumns fits the status and ask columns to their text and gives the
// name the rest of the list's width.
func (w *mainWindow) sizeColumns() {
	list := control(w.hwnd, idMainList)
	var cr [4]int32
	procGetClientRect.Call(list, uintptr(unsafe.Pointer(&cr)))
	rest := int(cr[2])
	for i := len(mainColumns) - 1; i > 0; i-- {
		procSendMessageW.Call(list, lvmSetColumnWidth, uintptr(i), lvscwAutosizeHeader)
		width, _, _ := procSendMessageW.Call(list, lvmGetColumnWidth, uintptr(i), 0)
		rest -= int(width)
	}
	procSendMessageW.Call(list, lvmSetColumnWidth, 0, uintptr(max(rest, scale(120, w.ui.dpi))))
}

// selected returns the row selected in the list, or nil.
func (w *mainWindow) selected() *vaultops.IdentityView {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, idMainList), lvmGetNextItem, ^uintptr(0), lvniSelected)
	i := int(int32(r))
	if i < 0 || i >= len(w.rows) {
		return nil
	}
	return &w.rows[i]
}

// actions is what the buttons may do now: nothing while an operation runs,
// except copy, which touches only the clipboard.
func (w *mainWindow) actions() MainActions {
	a := mainActions(w.state, w.selected())
	if w.busy {
		return MainActions{Copy: a.Copy}
	}
	return a
}

// updateButtons enables what the state and selection allow, fills the
// details pane for the selected key, and lays the window out again for
// labels that changed.
func (w *mainWindow) updateButtons() {
	// Windows takes the focus from a control that is disabled, so who had it
	// has to be known before.
	had, _, _ := procGetFocus.Call()
	a := w.actions()
	enable := func(id int, on bool) {
		procEnableWindow.Call(control(w.hwnd, id), boolArg(on))
		if g, ok := buttonGlyphs[uint16(id)]; ok {
			w.setButtonIcon(id, g, on)
		}
	}
	onKeys := func(id uint16, visible bool) { w.show(id, visible && w.page == pageKeys) }
	onVault := func(id uint16, visible bool) { w.show(id, visible && w.page == pageVault) }
	for _, id := range []uint16{idMainCreateKey, idMainAudit, idMainRefresh, idMainList, idMainDetailTitle, idMainDetailSub} {
		onKeys(id, true)
	}

	// With no vault yet there is nothing to add keys to: the Vault page
	// creates one.
	needsVault := w.state.needsVault()
	enable(idMainAdd, a.Add)
	enable(idMainCreateKey, !w.busy)
	setText(control(w.hwnd, idMainAudit), auditLabel(w.t.lastAudit()))
	enable(idMainAudit, !w.busy)
	w.show(idMainProfile, w.state.Managed && len(w.state.Profiles) > 0)
	enable(idMainProfile, !w.busy)
	w.show(idMainProfileLabel, w.state.Managed && len(w.state.Profiles) > 0)
	onKeys(idMainAdd, !needsVault)
	enable(idMainLogPanel, true)
	enable(idMainRemove, a.Remove)
	enable(idMainRename, a.Rename)
	enable(idMainCopyFp, a.Copy)
	enable(idMainCopyPub, a.Copy)
	enable(idKeyCopy, a.Copy)
	enable(idKeyMore, w.selected() != nil)
	enable(idMainAttachCert, a.AttachCert)
	if a.UnlockKey {
		setText(control(w.hwnd, idMainLoad), "Un&lock…")
	} else if a.Unload {
		setText(control(w.hwnd, idMainLoad), "&Unload")
	} else {
		setText(control(w.hwnd, idMainLoad), "L&oad")
	}
	enable(idMainLoad, a.Load || a.Unload || a.UnlockKey)
	w.setButtonIcon(idMainLoad, loadGlyph(a), a.Load || a.Unload || a.UnlockKey)
	// Named by the agent's state, not by what is enabled, so a stopped agent
	// that cannot start yet (a vault agent with no vault) reads Start, greyed.
	toggle := MainActions{Start: !w.state.Reachable, Stop: w.state.Reachable}
	setText(control(w.hwnd, idMainAgentToggle), agentToggleLabel(toggle))
	enable(idMainAgentToggle, a.Start || a.Stop)
	w.setButtonIcon(idMainAgentToggle, agentGlyph(toggle), a.Start || a.Stop)
	w.show(idMainAgentToggle, w.state.Managed)
	// Locking, in the header with the agent's buttons, since it is about
	// what the agent holds, whatever page is shown. Its name goes by the
	// state, not by what is enabled, so it keeps it while the window is busy.
	lock := headerLock(w.state)
	setText(control(w.hwnd, idMainLock), lock.label())
	enable(idMainLock, lock.Enabled && !w.busy)
	w.setButtonIcon(idMainLock, lock.glyph(), lock.Enabled && !w.busy)
	w.show(idMainLock, lock.Shown)
	// Restarting is how saved settings reach the agent: always there for an
	// agent sshush runs, enabled while it runs.
	w.show(idMainRestart, w.state.Managed)
	enable(idMainRestart, canRestart(w.state) && !w.busy)
	enable(idMainSelftest, !w.busy)
	enable(idMainDoctor, !w.busy)
	enable(idSetWizard, !w.busy)
	enable(idMainInfo, !w.busy)
	onKeys(idMainFilterLabel, w.filtered())
	onKeys(idMainFilter, w.filtered())
	enable(idMainRefresh, !w.busy)

	w.detail = detailOf(w.state, w.selected())
	if w.detail.FromLinux != "" {
		hwnd := w.hwnd
		done := func() { procPostMessageW.Call(hwnd, wmMainProbed, 0, 0) }
		if distro, ok := w.probe.lookup(w.detail.FromLinux, done); ok && distro != "" {
			w.detail = w.detail.withDistro(distro)
		}
	}
	enable(idMainOpenFrom, w.detail.FromReveal != "")
	setText(control(w.hwnd, idMainDetailTitle), w.detail.Title)
	setText(control(w.hwnd, idMainDetailSub), w.detail.Sub)
	setText(control(w.hwnd, idMainFp), w.detail.Fingerprint)
	setText(control(w.hwnd, idMainPub), w.detail.PublicKey)
	setText(control(w.hwnd, idMainCert), strings.Join(w.detail.Certificate, "\r\n"))
	setText(control(w.hwnd, idMainFrom), w.detail.From)
	w.updateDetails(onKeys)

	// The Vault page. Every control is always there; what cannot be done
	// now is greyed, so nothing moves as the state changes.
	va := vaultActions(w.state)
	if w.busy {
		va = VaultActions{CopyPath: va.CopyPath, OpenFolder: va.OpenFolder}
	}
	w.vault = vaultOf(w.state)
	setText(control(w.hwnd, idVaultTitle), w.vault.Title)
	setText(control(w.hwnd, idVaultSub), w.vault.Sub)
	for id := range vaultPage {
		onVault(id, true)
	}
	for i := range vaultRowCount {
		shown := i < len(w.vault.Rows)
		if shown {
			setText(control(w.hwnd, int(vaultRowLabel(i))), w.vault.Rows[i].Label)
			setText(control(w.hwnd, int(vaultRowValue(i))), w.vault.Rows[i].Value)
		}
		onVault(vaultRowLabel(i), shown)
		onVault(vaultRowValue(i), shown)
	}
	for id, text := range w.vault.Captions {
		setText(control(w.hwnd, int(id)), text)
	}
	// Creating the vault is for until there is one; after that it never applies.
	enable(idMainCreateVault, va.CreateVault)
	onVault(idMainCreateVault, vaultActions(w.state).CreateVault)
	enable(idVaultOpenFolder, va.OpenFolder)
	enable(idVaultCopyPath, va.CopyPath)
	enable(idVaultPasswd, va.ChangePassphrase)
	enable(idVaultRecovery, va.NewRecovery)
	enable(idVaultBackup, va.Backup)
	enable(idVaultImport, va.Import)
	w.showHello()
	// Auto-lock is a setting in the config, whatever the agent serves now.
	for _, id := range autoLockControls {
		procEnableWindow.Call(control(w.hwnd, int(id)), boolArg(!w.busy))
	}

	// The Activity page.
	for id := range activityPage {
		w.show(id, w.page == pageActivity)
	}
	enable(idActOpenLog, true)

	// The Known hosts page.
	for id := range hostsPage {
		w.show(id, w.page == pageHosts)
	}
	enable(idHostsRefresh, true)
	enable(idHostsRemove, true)
	enable(idHostsAdd, !w.busy)

	// The Connections page.
	for id := range connectionsPage {
		w.show(id, w.page == pageConnections)
	}
	enable(idConnRefresh, true)
	enable(idConnOpen, w.connSelected() >= 0)

	w.showLevel()

	// The Settings page.
	shown := categoryControls(w.category)
	for id := range settingsPage {
		w.show(id, w.page == pageSettings && (id == idCatList || slices.Contains(shown, id)))
	}
	w.updateSettings()
	w.updateNow()
	w.layout()

	// A disabled or hidden control cannot keep the focus; hand it to the
	// list, or on the Vault page to its tab.
	focus, _, _ := procGetFocus.Call()
	if focus == 0 {
		focus = had
	}
	if focus != 0 {
		on, _, _ := procIsWindowEnabled.Call(focus)
		if id, _, _ := procGetDlgCtrlID.Call(focus); on == 0 || w.hidden[uint16(id)] {
			if w.busy && !w.hidden[uint16(id)] {
				w.lostFocus = int(id) // to get it back
			}
			to := idMainList
			switch w.page {
			case pageVault:
				to = idMainTabVault
			case pageSettings:
				to = idMainTabSettings
			case pageActivity:
				to = idMainTabActivity
			case pageHosts:
				to = idMainTabHosts
			case pageConnections:
				to = idMainTabConnections
			}
			procSendMessageW.Call(w.hwnd, wmNextDlgCtl, control(w.hwnd, to), 1)
		}
	}
}

// selectPage shows page, and on the Vault page looks at the agent again, so
// what it says about the vault file is current.
func (w *mainWindow) selectPage(page int) {
	if page == w.page || w.leaving {
		return
	}
	if w.page == pageKeys && w.draft.dirty() {
		w.checkTab() // the tab the click checked goes back
		w.leaveDetails(func() { w.selectPage(page) })
		return
	}
	asked := w.page == pageSettings && w.settings.dirty()
	if w.page == pageSettings {
		w.leaving = true // the question moves the focus, which clicks a tab
		left := w.leaveSettings()
		w.leaving = false
		if !left {
			w.checkTab() // the tab the click checked goes back, and the focus
			focus, _, _ := procGetFocus.Call()
			if id, _, _ := procGetDlgCtrlID.Call(focus); !settingsPage[uint16(id)] { // where what is wrong is
				procSendMessageW.Call(w.hwnd, wmNextDlgCtl, control(w.hwnd, idMainTabSettings), 1)
			}
			return
		}
	}
	w.page = page
	if !w.busy && !asked { // what came of asking stays
		w.setStatus(w.status())
		w.actionErr = false
	}
	w.checkTab()
	w.updateButtons()
	switch {
	case page == pageSettings:
		w.showApproval()
		w.loadApp()
		w.loadSettings() // the file may have changed since
		w.updateSettings()
		w.updateNow()
		w.categoryShown()
	case page == pageActivity:
		w.fillActivity(false)
	case page == pageHosts:
		w.loadHosts() // ssh may have added to it since
	case page == pageConnections:
		w.t.connectChanged() // the files may have changed since
		w.t.askWSLHosts()
		w.connNote = false
		w.fillConnections()
	case page == pageVault:
		w.showAutoLock() // the file may have changed since
		if !w.busy {
			w.run("", nil)
		}
	}
}

// status is what the status line says when nothing has just been done.
func (w *mainWindow) status() (text string, isErr bool) {
	text, isErr = mainStatus(w.state)
	if reason := restartReason(w.state, w.restartPending); reason != "" && !isErr {
		text = reason
	}
	return text, isErr
}

// checkTab draws the page tabs again, the one for the page shown selected.
func (w *mainWindow) checkTab() {
	for _, id := range []int{idMainTabKeys, idMainTabVault, idMainTabActivity, idMainTabHosts, idMainTabConnections, idMainTabSettings} {
		procSendMessageW.Call(control(w.hwnd, id), bmSetCheck, boolArg(tabPage(uint16(id)) == w.page), 0)
		procRedrawWindow.Call(control(w.hwnd, id), 0, 0, rdwInvalidate|rdwErase)
	}
}

// isVaultRowLabel reports whether id labels one of the Vault page's facts.
func isVaultRowLabel(id uint16) bool {
	return id >= idVaultRows && id < idVaultRows+2*vaultRowCount && (id-idVaultRows)%2 == 0
}

// layout places every control for the window's current size.
func (w *mainWindow) layout() {
	var cr [4]int32
	procGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&cr)))
	m := layoutMetrics{dpi: w.ui.dpi, natural: w.naturalWidths(), hidden: w.hidden, certLines: len(w.detail.Certificate)}
	// The public key's field is as tall as the key wraps to. The field
	// breaks the line after the key's type, and the rest, one long word,
	// wherever it reaches the edge.
	boxes := mainLayout(int(cr[2]), int(cr[3]), m)
	if pub := boxes[idMainPub]; pub.w > 0 && w.detail.PublicKey != "" {
		field := control(w.hwnd, idMainPub)
		inner := max(pub.w-scale(12, w.ui.dpi), 1)
		_, rest, _ := strings.Cut(w.detail.PublicKey, " ")
		m.pubLines = 1 + (textWidth(field, rest)+inner-1)/inner
		if textWidth(field, w.detail.PublicKey) <= inner {
			m.pubLines = 1
		}
		boxes = mainLayout(int(cr[2]), int(cr[3]), m)
	}
	dwp, _, _ := procBeginDeferWindowPos.Call(uintptr(len(boxes)))
	for id, b := range boxes {
		h := control(w.hwnd, int(id))
		if h == 0 {
			continue
		}
		if dwp != 0 {
			dwp, _, _ = procDeferWindowPos.Call(dwp, h, 0, uintptr(b.x), uintptr(b.y), uintptr(b.w), uintptr(b.h), swpNoZOrderActivate)
		}
		if dwp == 0 {
			procSetWindowPos.Call(h, 0, uintptr(b.x), uintptr(b.y), uintptr(b.w), uintptr(b.h), swpNoZOrderActivate)
		}
	}
	if dwp != 0 {
		procEndDeferWindowPos.Call(dwp)
	}
	w.sizeColumns()
	procSendMessageW.Call(control(w.hwnd, idCatList), lvmSetColumnWidth, 0, uintptr(scale(lyCatW-6, w.ui.dpi)))
	procRedrawWindow.Call(w.hwnd, 0, 0, rdwInvalidate|rdwErase|rdwAllChildren)
}

// naturalWidths measures each button, and the labels that size to their
// text, in the window's font.
func (w *mainWindow) naturalWidths() map[uint16]int {
	pad, iconW, minW := scale(buttonPad, w.ui.dpi), scale(glyphPixels+glyphGap, w.ui.dpi), scale(buttonMinWidth, w.ui.dpi)
	out := map[uint16]int{}
	for _, id := range []uint16{idMainLock, idMainAgentToggle, idMainAdd, idMainCreateKey, idMainAudit, idMainRefresh,
		idMainCreateVault, idMainCopyFp, idMainCopyPub, idMainAttachCert, idMainOpenFrom, idMainLoad, idKeyCopy, idKeyMore, idKeySave, idKeyTabDetails, idKeyTabData, idMainRename, idMainRemove, idMainSelftest, idMainDoctor, idMainInfo, idSetWizard, idWSLAgain, idWSLSetUp, idWSLRemove, idCygwinCopy,
		idMainTabKeys, idMainTabVault, idMainTabActivity, idMainTabHosts, idMainTabConnections, idHostsAdd, idHostsRefresh, idHostsRemove, idConnRefresh, idConnOpen, idActOpenLog, idMainLogPanel, idMainTabSettings, idVaultOpenFolder, idVaultCopyPath, idVaultBackup, idVaultImport,
		idMainRestart, idVaultPasswd, idVaultRecovery, idSetSocketDefault, idSetVaultBrowse, idSetKeysAdd, idSetKeysRemove,
		idSetDirsAdd, idSetDirsRemove, idSetSave, idSetDiscard} {
		content := textWidth(w.hwnd, windowText(control(w.hwnd, int(id))))
		if id == idMainLock {
			// Its label changes; it is as wide as its longer, so the header
			// does not shift.
			for _, locked := range []bool{false, true} {
				content = max(content, textWidth(w.hwnd, strings.ReplaceAll(HeaderLock{Locked: locked}.label(), "&", "")))
			}
		}
		if hasGlyph(id) {
			content += iconW
		}
		out[id] = max(content+2*pad, minW)
	}
	// A check box's box and the gap after it are about as wide as an icon.
	out[idMainStartup] = textWidth(w.hwnd, windowText(control(w.hwnd, idMainStartup))) + iconW + scale(8, w.ui.dpi)
	for _, id := range []uint16{idAutoLockSession, idAutoLockSleep} {
		out[id] = textWidth(w.hwnd, windowText(control(w.hwnd, int(id)))) + iconW + scale(8, w.ui.dpi)
	}
	for _, id := range []uint16{idKeyTagsLabel, idKeyExpiresLabel} {
		out[id] = textWidth(w.hwnd, windowText(control(w.hwnd, int(id))))
	}
	for id := range settingsCaptionIDs {
		out[id] = textWidth(w.hwnd, windowText(control(w.hwnd, int(id)))) + scale(2, w.ui.dpi)
	}
	out[idMainFilterLabel] = textWidth(w.hwnd, windowText(control(w.hwnd, idMainFilterLabel)))
	out[idActFilterLabel] = textWidth(w.hwnd, windowText(control(w.hwnd, idActFilterLabel)))
	out[idHostsFilterLabel] = textWidth(w.hwnd, windowText(control(w.hwnd, idHostsFilterLabel)))
	out[idConnFilterLabel] = textWidth(w.hwnd, windowText(control(w.hwnd, idConnFilterLabel)))
	out[idMainThemeLabel] = textWidth(w.hwnd, windowText(control(w.hwnd, idMainThemeLabel)))
	out[idMainVersion] = textWidth(w.hwnd, windowText(control(w.hwnd, idMainVersion))) + scale(4, w.ui.dpi)
	return out
}

// setButtonIcon shows glyph on the button id, grey when it is disabled.
func (w *mainWindow) setButtonIcon(id int, glyph rune, enabled bool) {
	if glyph == 0 {
		return
	}
	color := glyphColor(uint16(id), glyph, enabled, darkNow())
	if highContrast() {
		color = sysColor(colorBtnText)
		if !enabled {
			color = sysColor(colorGrayText)
		}
	}
	list := w.ui.glyphImages(glyph, color)
	w.ui.setButtonGlyph(control(w.hwnd, id), list)
}

// customDraw draws the rows of the pages' lists: it greys those for keys the
// agent is not serving, and in dark mode marks the selected row of a list
// without the focus, which Windows' own dark theme hardly does.
func (w *mainWindow) customDraw(hwnd, lParam uintptr) uintptr {
	cd := *(**nmLVCustomDraw)(unsafe.Pointer(&lParam))
	if cd.drawStage == cddsPrePaint {
		return setMsgResult(hwnd, cdrfNotifyItemDrw)
	}
	list := control(hwnd, int(cd.hdr.idFrom))
	state, _, _ := procSendMessageW.Call(list, lvmGetItemState, cd.itemSpec, lvisSelected)
	focus, _, _ := procGetFocus.Call()
	selected := state&lvisSelected != 0
	marked := selected && focus != list && darkNow()
	switch cd.drawStage {
	case cddsItemPrePaint:
		result := uintptr(cdrfDoDefault)
		if i := int(cd.itemSpec); cd.hdr.idFrom == idMainList && i < len(w.rows) && Dimmed(w.rows[i]) && !selected {
			cd.clrText = themeColor(dimText, colorGrayText)
			result = cdrfNewFont
		}
		if marked {
			fillRect(cd.hdc, cd.rc, darkSelected)
			cd.clrText, cd.clrTextBk = darkText, darkSelected
			cd.itemState &^= cdisSelected | cdisFocus // the theme still tints it
			result = cdrfNewFont | cdrfNotifyPostPnt
		}
		return setMsgResult(hwnd, result)
	case cddsItemPostPaint:
		if marked {
			bar := cd.rc
			bar[2] = bar[0] + int32(scale(tabBarPixels, w.ui.dpi))
			fillRect(cd.hdc, bar, accentColor(true))
		}
	}
	return setMsgResult(hwnd, cdrfDoDefault)
}

func fillRect(hdc uintptr, rc [4]int32, color colorRef) {
	brush, _, _ := procCreateSolidBrush.Call(uintptr(color))
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), brush)
	procDeleteObject.Call(brush)
}

func (w *mainWindow) setStatus(text string, isErr bool) {
	if w.setStatusQuietly(text, isErr) {
		announce(control(w.hwnd, idMainStatus))
	}
}

// setStatusQuietly is setStatus for what changes by itself and often, which a
// screen reader should not say each time. It reports whether the text changed.
func (w *mainWindow) setStatusQuietly(text string, isErr bool) (changed bool) {
	w.statusErr, w.actionErr = isErr, isErr
	changed = windowText(control(w.hwnd, idMainStatus)) != text
	setText(control(w.hwnd, idMainStatus), text)
	// The colour comes from WM_CTLCOLORSTATIC, so repaint even when the text
	// stays the same.
	procRedrawWindow.Call(control(w.hwnd, idMainStatus), 0, 0, rdwInvalidate|rdwErase)
	return changed
}

// listKey handles the list's keyboard shortcuts. Enter arrives as idOK and
// the menu key as WM_CONTEXTMENU.
func (w *mainWindow) listKey(vk uint16) {
	ctrl, _, _ := procGetKeyState.Call(vkControl)
	switch {
	case vk == vkDelete:
		w.remove()
	case vk == vkF2:
		w.rename()
	case vk == vkF5:
		w.run("Asking the agent…", nil)
	case vk == 'C' && int16(ctrl) < 0:
		w.copyPublicKey()
	}
}

// attachCertificate asks for a certificate file and gives it to the selected key.
func (w *mainWindow) attachCertificate() {
	sel := w.selected()
	if sel == nil || !w.actions().AttachCert {
		return
	}
	id, hwnd, socketPath := *sel, w.hwnd, w.t.environment().SocketPath
	w.run("Waiting for a certificate file…", func() opResult {
		path, err := pickCertificate(hwnd)
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		return done("Attached the certificate to "+identityName(id)+".", AttachCertificate(socketPath, path, id.Fingerprint))
	})
}

// The actions. Each checks it is allowed now, since a key press or double
// click can ask for one whose button is disabled.

func (w *mainWindow) startOrStop() {
	a := w.actions()
	t := w.t
	switch {
	case a.Start:
		w.run("Starting the agent…", func() opResult {
			if err := StartAgent(t.environment().SocketPath); err != nil {
				return opResult{err: fmt.Errorf("could not start the agent: %w", err)}
			}
			// As 'sshush start' does, ask for the passphrase straight away.
			if s := Probe(t.environment().SocketPath); s.Err == nil && s.Backend.Mode == "vault" && s.Backend.VaultLocked {
				if err := t.promptUnlock(); err != nil && !errors.Is(err, errCancelled) {
					return opResult{err: err}
				}
			}
			return opResult{status: "Started the agent."}
		})
	case a.Stop:
		if !w.mayStop(false) {
			return
		}
		w.run("Stopping the agent…", func() opResult {
			if err := StopAgent(); err != nil {
				return opResult{err: fmt.Errorf("could not stop the agent: %w", err)}
			}
			return opResult{status: "Stopped the agent. Its keys have left memory."}
		})
	}
}

func (w *mainWindow) lockOrUnlock() {
	a := w.actions()
	t := w.t
	switch {
	case a.Unlock:
		w.run("Waiting for the passphrase…", func() opResult {
			err := t.promptUnlock()
			if errors.Is(err, errCancelled) {
				return opResult{}
			}
			return done("Unlocked the vault.", err)
		})
	case a.Lock:
		w.run("Locking…", func() opResult {
			return done("Locked the vault. Its keys have left the agent.", vaultops.Lock(t.environment()))
		})
	}
}

// createVault asks for a passphrase, twice, creates the vault with a
// recovery phrase and shows the phrase once. When the agent is to serve the
// vault it starts on it, unlocked; when it serves key files, config is made
// to name the new vault, and the user is asked whether to switch to it now.
func (w *mainWindow) createVault() {
	if !w.vaultActionsNow().CreateVault {
		return
	}
	hwnd, t := w.hwnd, w.t
	aside := w.state.VaultAside
	w.run("Creating the vault…", func() opResult {
		pass, err := askNewPassphrase(hwnd)
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		defer clear(pass)
		env := vaultEnv(t.environment())
		res, err := vaultops.Init(env, pass, vaultops.InitOptions{Recovery: true})
		if err != nil {
			return opResult{err: err}
		}
		showRecoveryPhrase(hwnd, recoveryMessage(res.RecoveryFile), res.Mnemonic)
		if aside {
			return w.afterCreateAside(env, res.VaultPath, pass)
		}
		// The agent was waiting for this vault: start it, and unlock the
		// vault with the passphrase just chosen rather than ask again.
		if Probe(env.SocketPath).Err != nil && !env.AgentUnmanaged {
			if err := StartAgent(env.SocketPath); err != nil {
				return opResult{err: fmt.Errorf("created the vault, but could not start the agent: %w", err)}
			}
		}
		if s := Probe(env.SocketPath); s.Err == nil && s.Backend.Mode == "vault" && s.Backend.VaultLocked {
			if err := vaultops.UnlockPassphrase(t.environment(), pass); err != nil {
				return opResult{err: fmt.Errorf("created the vault, but could not unlock it: %w", err)}
			}
		}
		return opResult{status: "Created and unlocked the vault. Add keys to it to use them."}
	})
}

// mayStop asks before stopping the agent loses keys, with No the default.
func (w *mainWindow) mayStop(restart bool) bool {
	n := keysLost(w.state)
	return n == 0 || messageBoxOwned(w.hwnd, stopQuestion(n, restart), mbYesNo|mbIconWarning|mbDefButton2) == idYes
}

// restart stops the agent and starts it again with the settings as config
// has them now.
func (w *mainWindow) restart() {
	if !canRestart(w.state) || w.busy || !w.mayStop(true) {
		return
	}
	t := w.t
	w.run("Restarting the agent…", func() opResult {
		aligned, err := restartAgent(t)
		if err != nil {
			return opResult{err: err}
		}
		return opResult{status: "Restarted the agent with the current settings." + alignedNote(aligned)}
	})
	w.restartPending = false
}

// afterCreateAside follows creating a vault the agent does not serve: config
// is made to name it, so the CLI finds it too, and the user may switch the
// agent to it at once, unlocked with pass.
func (w *mainWindow) afterCreateAside(env vaultops.Env, vaultFile string, pass []byte) opResult {
	t := w.t
	cfgPath := runtime.ConfigPathDefault()
	if env.VaultPath != t.environment().VaultPath { // config named none
		s, err := config.ReadCoreSettings(cfgPath)
		if err == nil {
			s.VaultPath = homePath(vaultFile)
			err = config.WriteCoreSettingsToPath(cfgPath, s)
		}
		if err != nil {
			return opResult{err: fmt.Errorf("created the vault, but could not name it in config: %w", err)}
		}
		if err := t.reloadEnv(); err != nil {
			return opResult{err: fmt.Errorf("created the vault, but could not read the config back: %w", err)}
		}
	}
	if !t.environment().AgentUnmanaged &&
		messageBoxOwned(w.hwnd, switchQuestion(true, true)+"\n\nSwitch now? You can do it later on the Settings tab.", mbYesNo|windows.MB_ICONQUESTION) == idYes {
		if err := switchAgent(t, true, pass); err != nil {
			return opResult{err: fmt.Errorf("created the vault, but could not switch to it: %w", err)}
		}
		return opResult{status: "Created the vault, and the agent now serves it. Add keys to it to use them."}
	}
	return opResult{status: "Created the vault. The agent still serves key files; switch on the Settings tab, under Agent, when you are ready."}
}

func (w *mainWindow) add() {
	if !w.actions().Add {
		return
	}
	w.addFrom(pickKeyFiles)
}

// addFrom adds the key files that find returns.
func (w *mainWindow) addFrom(find func() ([]string, error)) {
	socketPath, into := w.t.environment().SocketPath, "the agent"
	if w.state.isVault() {
		into = "the vault"
	}
	w.run("Adding keys…", func() opResult {
		paths, err := find()
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		added, err := AddKeys(socketPath, paths, askKeyPassphrase)
		if err != nil && added > 0 {
			err = fmt.Errorf("added %s, but %w", plural(added, "key"), err)
		}
		return done(fmt.Sprintf("Added %s to %s.", plural(added, "key"), into), err)
	})
}

// createKey makes a new key pair, as 'sshush create' does, and adds it to
// the agent when the user leaves that box ticked.
func (w *mainWindow) createKey() {
	if w.busy {
		return
	}
	hwnd, socketPath, canAdd := w.hwnd, w.t.environment().SocketPath, w.actions().Add
	addLabel := "&Add it to the agent"
	if w.state.isVault() {
		addLabel = "&Add it to the vault"
	}
	w.run("Creating a key…", func() opResult {
		path, add, err := promptCreateKey(hwnd, addLabel)
		if errors.Is(err, errCancelled) {
			return opResult{}
		}
		if err != nil {
			return opResult{err: err}
		}
		made := "Created " + utils.DisplayPath(path) + " and its .pub"
		switch {
		case !add:
			return opResult{status: made + "."}
		case !canAdd:
			return opResult{status: made + ". Start or unlock the agent, then add it."}
		}
		if _, err := AddKeys(socketPath, []string{path}, nil); err != nil {
			return opResult{err: fmt.Errorf("created %s, but could not add it: %w", utils.DisplayPath(path), err)}
		}
		return opResult{status: made + ", and added it."}
	})
}

func (w *mainWindow) remove() {
	sel := w.selected()
	if !w.actions().Remove || sel == nil {
		return
	}
	id := *sel
	text := "Remove " + identityName(id) + " from the vault?\n\n" + id.Fingerprint +
		"\n\nThe vault's copy of the private key is deleted and cannot be recovered. " +
		"The key file it was added from, if any, is left alone."
	if messageBoxOwned(w.hwnd, text, mbYesNo|mbIconWarning|mbDefButton2) != idYes {
		return
	}
	env := w.t.environment()
	w.run("Removing "+identityName(id)+"…", func() opResult {
		_, err := vaultops.Remove(env, []string{id.Fingerprint})
		res := done("Removed "+identityName(id)+" from the vault.", err)
		if err == nil {
			res.after = func() { w.dropDraft(id.Fingerprint) }
		}
		return res
	})
}

// toggleLoaded loads the selected key into the running agent, or unloads it;
// neither deletes anything.
func (w *mainWindow) toggleLoaded() {
	sel := w.selected()
	a := w.actions()
	if sel != nil && a.UnlockKey {
		w.unlockKey()
		return
	}
	if sel == nil || !(a.Load || a.Unload) {
		return
	}
	id, env, inVault := *sel, w.t.environment(), w.state.isVault()
	if a.Load {
		w.run("Loading "+identityName(id)+"…", func() opResult {
			_, err := vaultops.SessionLoad(env, []string{id.Fingerprint})
			return done("Loaded "+identityName(id)+" until the agent stops.", err)
		})
		return
	}
	kept := "; it stays in the vault."
	if !inVault {
		kept = "; its key file is untouched."
	}
	w.run("Unloading "+identityName(id)+"…", func() opResult {
		return done("Unloaded "+identityName(id)+kept, UnloadKey(env.SocketPath, id.Fingerprint))
	})
}

// setAutoload has the selected key loaded when the vault is unlocked, or not.
func (w *mainWindow) setAutoload(on bool) {
	sel := w.selected()
	if sel == nil || !w.actions().Autoload {
		return
	}
	id, env := *sel, w.t.environment()
	w.run("Saving…", func() opResult {
		status := identityName(id) + " will stay unloaded until you load it."
		if on {
			status = identityName(id) + " will load whenever the vault is unlocked."
		}
		_, err := vaultops.SetAutoload(env, []string{id.Fingerprint}, on)
		return done(status, err)
	})
}

// rename asks for a new comment for the selected key and saves it.
func (w *mainWindow) rename() {
	sel := w.selected()
	if sel == nil || !w.actions().Rename {
		return
	}
	id, env, hwnd, keyPaths := *sel, w.t.environment(), w.hwnd, w.t.keyPaths
	w.run("Renaming…", func() opResult {
		spec := inputSpec{
			title:   "Rename key",
			message: "A key's name is its comment: what ssh-add -l shows, and what follows the key in authorized_keys.",
			initial: id.Comment,
			okLabel: "Rename",
		}
		for {
			b, button, err := promptInput(hwnd, spec)
			if err != nil {
				return opResult{err: err}
			}
			if button != idOK {
				return opResult{}
			}
			comment := strings.TrimSpace(string(b))
			status, err := RenameKey(env, keyPaths, id, comment)
			var invalid *invalidCommentError
			if errors.As(err, &invalid) {
				spec.initial, spec.errText = comment, invalid.Error()
				continue
			}
			return done(status, err)
		}
	})
}

func (w *mainWindow) copyFingerprint() {
	if w.actions().Copy {
		w.copied(w.detail.Fingerprint, "fingerprint")
	}
}

func (w *mainWindow) copyPublicKey() {
	if w.actions().Copy {
		w.copied(w.detail.PublicKey, "public key")
	}
}

func (w *mainWindow) copied(text, what string) {
	if err := osCopy(text); err != nil {
		w.setStatus("Could not copy the "+what+": "+err.Error(), true)
		return
	}
	w.setStatus("Copied the "+what+" of "+w.detail.Title+".", false)
}

// showVaultInExplorer opens the vault's folder with the file selected, or
// with no file yet the nearest folder there is.
func (w *mainWindow) showVaultInExplorer() {
	w.revealInExplorer(w.vault.Path, "", "The vault's folder does not exist yet.")
}

// showKeyFileInExplorer opens the folder the selected key was added from,
// with its file selected.
func (w *mainWindow) showKeyFileInExplorer() {
	w.revealInExplorer(w.detail.FromReveal,
		"The key file is no longer there; opened the nearest folder that is.",
		"The folder the key was added from is no longer there.")
}

// revealInExplorer opens Explorer with path selected or, when path is gone,
// at the nearest folder above it that exists, saying moved. With no folder
// left at all it says gone.
func (w *mainWindow) revealInExplorer(path, moved, gone string) {
	if path == "" {
		return
	}
	args := `/select,"` + path + `"`
	if _, err := os.Stat(path); err != nil {
		dir := filepath.Dir(path)
		for {
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				w.setStatus(gone, false)
				return
			}
			dir = parent
		}
		args = `"` + dir + `"`
		if moved != "" {
			w.setStatus(moved, false)
		}
	}
	verb, _ := windows.UTF16PtrFromString("open")
	exe, _ := windows.UTF16PtrFromString("explorer.exe")
	params, _ := windows.UTF16PtrFromString(args)
	if err := osShellExecute(windows.Handle(w.hwnd), verb, exe, params, nil, windows.SW_SHOWNORMAL); err != nil {
		w.setStatus("Could not open Explorer: "+err.Error(), true)
	}
}

func (w *mainWindow) copyVaultPath() {
	if w.vault.Path == "" {
		return
	}
	if err := osCopy(w.vault.Path); err != nil {
		w.setStatus("Could not copy the vault's path: "+err.Error(), true)
		return
	}
	w.setStatus("Copied the vault's path.", false)
}

// selftest runs the same checks as 'sshush selftest' and shows the report.
func (w *mainWindow) selftest() {
	socketPath := w.t.environment().SocketPath
	w.run("Running the selftest…", func() opResult {
		// The tray's own SSH_AUTH_SOCK is whatever it inherited; what matters
		// is the value new terminals, and so ssh, will get.
		persisted, _ := platform.PersistedEnv("SSH_AUTH_SOCK")
		report := selftest.Run(socketPath, persisted, persisted)
		res := opResult{report: selftestText(report), reportFlags: selftestIcon(report.Worst())}
		if last := report.Checks[len(report.Checks)-1]; last.Name == "sign" && last.Status == selftest.OK {
			res.report += "\n\n" + extendedQuestion
			res.onYes = func() { w.selftestExtended(socketPath, report) }
		}
		return res
	})
}

// extendedQuestion offers the extended selftest under a passing report.
const extendedQuestion = "Run the extended test? It logs in over SSH to a temporary sshush server on this PC, using the agent's first key. Nothing leaves this PC."

// selftestExtended adds the SSH login check to report, which passed as far as
// signing, and shows the whole report again.
func (w *mainWindow) selftestExtended(socketPath string, report selftest.Report) {
	w.run("Running the extended selftest…", func() opResult {
		report.Checks = append(report.Checks, selftest.Extended(socketPath))
		return opResult{report: selftestText(report), reportFlags: selftestIcon(report.Worst())}
	})
}

func (w *mainWindow) themeSelected() {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, idMainTheme), cbGetCurSel, 0, 0)
	if i := int(int32(r)); i >= 0 && i < len(themeChoices) {
		setThemeChoice(themeChoices[i].choice)
	}
}

func (w *mainWindow) startupToggled() {
	box := control(w.hwnd, idMainStartup)
	on, _, _ := procSendMessageW.Call(box, bmGetCheck, 0, 0)
	if err := setStartup(on == 1); err != nil {
		procSendMessageW.Call(box, bmSetCheck, boolArg(on != 1), 0)
		w.setStatus("Could not change whether sshush starts at sign-in: "+err.Error(), true)
		if errors.Is(err, errStartupInSettings) {
			openStartupSettings()
		}
		return
	}
	if on == 1 {
		w.setStatus("sshush will start in the notification area when you sign in.", false)
	} else {
		w.setStatus("sshush will no longer start when you sign in.", false)
	}
}

// oneLine joins a multi-line message, such as several joined errors, for the
// one-line status.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", "; ")), " ")
}

func setText(hwnd uintptr, text string) {
	if windowText(hwnd) == text {
		return // setting it again would repaint, and flicker
	}
	p, _ := windows.UTF16PtrFromString(text)
	procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
}

// show shows or hides the control id and remembers which, for the layout:
// Windows calls every control hidden until the window itself is shown.
func (w *mainWindow) show(id uint16, visible bool) {
	h := control(w.hwnd, int(id))
	if visible {
		procShowWindow.Call(h, swShow)
		delete(w.hidden, id)
	} else {
		procShowWindow.Call(h, swHide)
		w.hidden[id] = true
	}
}

// messageBoxOwned asks from the main window, which it disables until answered.
func messageBoxOwned(owner uintptr, text string, flags uint32) int {
	return osMessageBox(owner, text, flags)
}
