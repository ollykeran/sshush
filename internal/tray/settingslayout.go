package tray

import (
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/config"
)

// The Settings page has a list of categories at the left and the rows of the
// one chosen at the right. There are four kinds of row, and every setting of
// the app and the agent is in one. What config the agent reads is changed by
// Save, as a wrong pipe or a missing vault stops it; the rest acts at once.

// Settings page item IDs apart from those settingsCommand handles.
const (
	idCatList = 1500 + iota
	idThemeCaption
	idStartupCaption
	idUpdatesCaption
	idFlashCaption
	idWSLTitle
	idWSLDetailLabel
	idWSLStatus
	idWizardTitle
	idWizardCaption
	idCygwinCopy
	idAskTitle
	idAskMode
	idAskModeCaption
	idAskHello
	idAskHelloCaption
	idAskGrantsTitle
	idAskGrants
	idAskGrantsCaption
	idNoteOn
	idNoteOnCaption
	idNoteMarked
	idNoteMarkedCaption
	idNoteCert
	idNoteCertCaption
	idLogLevelCaption
	idAppLockCaption
	idAppUnlockCaption
	idAppTerminalCaption
	idAppCommandCaption
	idAppPuTTYCaption
	idAppMobaCaption
	idAppMobaOpenCaption
	idAppWSLCaption
)

// rowKind is how a row is laid out.
type rowKind int

const (
	rowButton rowKind = iota // title over caption, and a button at the right
	rowCombo                 // the same, with a drop-down
	rowCheck                 // a check box over its caption, and a button at the right if it has one
	rowField                 // title over a field with a button, if it has one, over the caption
	rowList                  // title over its caption, a list and its two buttons
	rowPane                  // title over a list beside a field for what is chosen, the caption and three buttons
)

// settingRow is a row, by the IDs of its parts; 0 for one it does not have.
// A check row's title is the check box.
type settingRow struct {
	kind                    rowKind
	title, control, caption uint16
	button, button2         uint16
	button3                 uint16
	detailTitle, detail     uint16
}

// category is one of the Settings page's.
type category struct {
	name  string
	saves bool // Save saves it
	rows  []settingRow
}

// The categories, in order.
const (
	catGeneral = iota
	catAgent
	catKeys
	catWSL
	catApproval
	catNotify
	catShortcuts
	catConnect // last, as catLabels is sized by it
)

var categories = []category{
	catGeneral: {"General", false, []settingRow{
		{kind: rowCombo, title: idMainThemeLabel, control: idMainTheme, caption: idThemeCaption},
		{kind: rowCheck, title: idMainStartup, caption: idStartupCaption},
		{kind: rowCheck, title: idAppUpdates, caption: idUpdatesCaption},
		{kind: rowCheck, title: idAppFlash, caption: idFlashCaption},
		{kind: rowCombo, title: idLogLevelLabel, control: idLogLevel, caption: idLogLevelCaption},
		{kind: rowButton, title: idWizardTitle, control: idSetWizard, caption: idWizardCaption},
	}},
	catAgent: {"Agent", true, []settingRow{
		{kind: rowCombo, title: idSetTypeTitle, control: idSetType, caption: idSetTypeCaption},
		{kind: rowField, title: idSetSocketTitle, control: idSetSocket, caption: idSetSocketCaption, button: idSetSocketDefault},
		{kind: rowField, title: idSetVaultTitle, control: idSetVaultPath, caption: idSetVaultCaption, button: idSetVaultBrowse},
		{kind: rowCheck, title: idSetPageant, caption: idSetPageantCaption},
		{kind: rowCheck, title: idSetCygwin, caption: idSetCygwinCaption, button: idCygwinCopy},
		{kind: rowCheck, title: idSetCards, caption: idSetCardsCaption},
	}},
	catKeys: {"Keys and folders", true, []settingRow{
		{kind: rowList, title: idSetKeysHeader, control: idSetKeysList, caption: idSetKeysCaption, button: idSetKeysAdd, button2: idSetKeysRemove},
		{kind: rowList, title: idSetDirsHeader, control: idSetDirsList, caption: idSetDirsCaption, button: idSetDirsAdd, button2: idSetDirsRemove},
	}},
	catWSL: {"WSL", false, []settingRow{
		{kind: rowPane, title: idWSLTitle, control: idWSLList, detailTitle: idWSLDetailLabel, detail: idWSLDetail, caption: idWSLStatus,
			button: idWSLAgain, button2: idWSLSetUp, button3: idWSLRemove},
	}},
	catApproval: {"Approval", false, []settingRow{
		{kind: rowCombo, title: idAskTitle, control: idAskMode, caption: idAskModeCaption},
		{kind: rowCheck, title: idAskHello, caption: idAskHelloCaption},
		{kind: rowButton, title: idAskGrantsTitle, control: idAskGrants, caption: idAskGrantsCaption},
	}},
	catNotify: {"Notifications", false, []settingRow{
		{kind: rowCheck, title: idNoteOn, caption: idNoteOnCaption},
		{kind: rowCheck, title: idNoteMarked, caption: idNoteMarkedCaption},
		{kind: rowCheck, title: idNoteCert, caption: idNoteCertCaption},
	}},
	catShortcuts: {"Shortcuts", false, []settingRow{
		{kind: rowCombo, title: idAppLockLabel, control: idAppLock, caption: idAppLockCaption},
		{kind: rowCombo, title: idAppUnlockLabel, control: idAppUnlock, caption: idAppUnlockCaption},
	}},
	catConnect: {"Connections", false, []settingRow{
		{kind: rowCombo, title: idAppTerminalLabel, control: idAppTerminal, caption: idAppTerminalCaption},
		{kind: rowField, title: idAppCommandLabel, control: idAppCommand, caption: idAppCommandCaption},
		{kind: rowCheck, title: idAppPuTTY, caption: idAppPuTTYCaption},
		{kind: rowCheck, title: idAppMoba, caption: idAppMobaCaption},
		{kind: rowCombo, title: idAppMobaOpenLabel, control: idAppMobaOpen, caption: idAppMobaOpenCaption},
		{kind: rowCheck, title: idAppWSL, caption: idAppWSLCaption},
	}},
}

// parts is the row's controls.
func (r settingRow) parts() []uint16 {
	return slices.DeleteFunc([]uint16{r.title, r.control, r.caption, r.button, r.button2, r.button3, r.detailTitle, r.detail}, func(id uint16) bool { return id == 0 })
}

// categoryControls is the controls of category i, Save's buttons included.
func categoryControls(i int) []uint16 {
	var ids []uint16
	for _, r := range categories[i].rows {
		ids = append(ids, r.parts()...)
	}
	if categories[i].saves {
		ids = append(ids, idSetDiscard, idSetSave)
	}
	return ids
}

// settingsPage holds every control on the Settings page, and settingsCaptionIDs
// its captions.
var settingsPage, settingsCaptionIDs = func() (page, captions map[uint16]bool) {
	page, captions = map[uint16]bool{idCatList: true}, map[uint16]bool{}
	for i, c := range categories {
		for _, id := range categoryControls(i) {
			page[id] = true
		}
		for _, r := range c.rows {
			captions[r.caption] = true
		}
	}
	return page, captions
}()

// categoryOf is the category the control id is in, and where to put the focus
// for what its row is about.
func categoryOf(id uint16) (cat int, focus uint16) {
	for i, c := range categories {
		for _, r := range c.rows {
			if slices.Contains(r.parts(), id) {
				if r.control == 0 {
					return i, r.title
				}
				return i, r.control
			}
		}
	}
	return catGeneral, 0
}

// categoryLabel is what the list says of category i. What is not saved is
// said in words. edited says what the form has changed.
func categoryLabel(i int, edited [2]bool) string {
	if i == catAgent && edited[0] || i == catKeys && edited[1] {
		return categories[i].name + " (not saved)"
	}
	return categories[i].name
}

// editedCategories says whether the form has changes in Agent, and in Keys
// and folders.
func editedCategories(saved, edit config.CoreSettings) [2]bool {
	agent := edit
	agent.KeyPaths, agent.SearchDirs = saved.KeyPaths, saved.SearchDirs
	return [2]bool{!agent.Equal(saved), !slices.Equal(edit.KeyPaths, saved.KeyPaths) || !slices.Equal(edit.SearchDirs, saved.SearchDirs)}
}

// atOnceCaptions are the captions that never change.
var atOnceCaptions = map[uint16]string{
	idThemeCaption:       "Light, dark, or as Windows is.",
	idStartupCaption:     "Starts the tray when you sign in, without opening this window.",
	idUpdatesCaption:     "Asks github.com once a day.",
	idFlashCaption:       "The icon in the notification area.",
	idWizardCaption:      "Find your keys, and make sshush the agent your programs use.",
	idAskHelloCaption:    "Windows verifies that it is you before a program is allowed.",
	idAskGrantsCaption:   "What may use keys without asking, for now.",
	idNoteOnCaption:      "Names the key and the program that used it.",
	idNoteMarkedCaption:  "Those ticked on the Keys tab.",
	idNoteCertCaption:    "For keys that are loaded.",
	idLogLevelCaption:    "What Activity and Show log have to show. Takes effect at once.",
	idAppLockCaption:     "Locks the vault from any program.",
	idAppUnlockCaption:   "Asks for the passphrase from any program.",
	idAppTerminalCaption: "Where the Connections tab runs ssh.",
	idAppCommandCaption:  "For A command, above. %h is the host, and %c the whole command, which WSL and MobaXterm rows need.",
	idAppPuTTYCaption:    "On the Connections tab, beside the hosts in your ssh config.",
	idAppMobaCaption:     "Its SSH sessions, as MobaXterm.ini has them.",
	idAppMobaOpenCaption: "ssh always uses this agent. MobaXterm does when it is set to use external Pageant.",
	idAppWSLCaption:      "From the ssh config of each distro set up to use this agent. A stopped distro is not started to look.",
}

// settingsTemplate is the Settings page's controls, hidden until its tab is
// chosen, in reading order. A caption comes after its control: a screen reader
// names a field by the label before it.
func settingsTemplate(btn func(uint16, string) dlgItem, label func(uint16, uint32, string) dlgItem) []dlgItem {
	texts := map[uint16]string{
		// The label's mnemonic moves the focus to the drop-down after it.
		idMainThemeLabel: "T&heme", idMainStartup: "Start at sign-&in", idAppUpdates: "Check for new versions",
		idAppFlash: "Flash the icon when a key is used", idWSLTitle: "Distros", idWSLDetailLabel: "How it reaches this agent", idWSLAgain: "Ask again", idWSLSetUp: "Set up…", idWSLRemove: "Remove…", idWizardTitle: "Setup", idSetWizard: "Run setup again…",
		idSetTypeTitle: "The agent serves", idSetSocketTitle: "Agent pipe", idSetSocketDefault: "Use default",
		idSetVaultTitle: "Vault file", idSetVaultBrowse: "Browse…", idSetPageant: "Also answer as Pageant",
		idSetCygwin: "Also answer Git Bash (Cygwin socket)", idCygwinCopy: "Copy line", idSetCards: "Show smartcard certificates",
		idSetKeysHeader: "Key files", idSetKeysAdd: "Add files…", idSetKeysRemove: "Remove",
		idSetDirsHeader: "Search folders", idSetDirsAdd: "Add folder…", idSetDirsRemove: "Remove",
		idAskTitle: "Ask before a key is used", idAskHello: "Verify with Windows Hello", idAskGrantsTitle: "Remembered approvals", idAskGrants: "View…",
		idNoteOn: "Each use of a key", idNoteMarked: "Only keys I choose", idNoteCert: "15 minutes before a certificate expires",
		idLogLevelLabel: "Record what the agent does",
		idAppLockLabel:  "Hotkey to lock", idAppUnlockLabel: "Hotkey to unlock", idAppTerminalLabel: "Connections open in",
		idAppCommandLabel: "Command", idAppPuTTY: "List PuTTY's saved sessions",
		idAppMoba: "List MobaXterm's sessions", idAppMobaOpenLabel: "MobaXterm sessions open in", idAppWSL: "List hosts in WSL distros",
	}
	list := func(id uint16) dlgItem {
		return dlgItem{style: wsChild | wsTabStop | wsVScroll | wsBorder | lbsNotify | lbsNoIntegral, id: id, class: classListBox}
	}
	items := []dlgItem{{style: wsChild | wsTabStop | wsBorder | lvsReport | lvsSingleSel | lvsShowSelAlway | lvsNoHeader,
		id: idCatList, className: classListView, text: "Settings"}}
	for _, c := range categories {
		for _, r := range c.rows {
			if r.kind == rowCheck {
				items = append(items, dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: r.title, class: classButton, text: texts[r.title]})
			} else if strings.Contains(texts[r.title], "&") {
				items = append(items, dlgItem{style: wsChild, id: r.title, class: classStatic, text: texts[r.title]})
			} else {
				items = append(items, label(r.title, ssEndEllipsis, texts[r.title]))
			}
			switch r.kind {
			case rowButton:
				items = append(items, btn(r.control, texts[r.control]))
			case rowCombo:
				items = append(items, dlgItem{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: r.control, class: classComboBox})
			case rowField:
				items = append(items, dlgItem{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: r.control, class: classEdit})
			case rowList:
				items = append(items, list(r.control))
			case rowPane:
				items = append(items, list(r.control), label(r.detailTitle, ssEndEllipsis, texts[r.detailTitle]), dlgItem{style: wsChild | wsTabStop | esReadOnly | esMultiline | esAutoVScroll | wsVScroll,
					exStyle: wsExClientEdge, id: r.detail, class: classEdit, text: ""})
			}
			for _, b := range []uint16{r.button, r.button2, r.button3} {
				if b != 0 {
					items = append(items, btn(b, texts[b]))
				}
			}
			items = append(items, label(r.caption, 0, atOnceCaptions[r.caption]))
		}
	}
	return append(items, btn(idSetDiscard, "Discard changes"), btn(idSetSave, "Save"))
}

// Sizes at 96 DPI.
const (
	lyCatW     = 168 // the list of categories
	lyCatRowH  = 20
	lySetMaxW  = 720 // past which a control is too far from its title
	lySetCtrlW = 200 // every control at the right
	lySetRowG  = 10  // between rows
)

// settingsLayout places the Settings page in body: the categories at the
// left, and every category's rows in the one place at the right.
func settingsLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	cw := s(lyCatW)
	out[idCatList] = box{body.x, body.y, cw, min(len(categories)*s(lyCatRowH)+s(10), body.h)}
	x := body.x + cw + s(lyMargin)
	w := min(max(body.x+body.w-x, 0), s(lySetMaxW))
	right, bottom := x+w, body.y+body.h

	k := &cardKit{out: out, m: m, x: x, w: w}
	sw, dw := k.nat(idSetSave, 90), k.nat(idSetDiscard, 120)
	out[idSetSave] = box{right - sw, bottom - btnH, sw, btnH}
	out[idSetDiscard] = box{right - sw - gap - dw, bottom - btnH, dw, btnH}

	// A caption as wide as cw takes one line or two; what is not measured, two.
	caption := func(id uint16, y, cw int) int {
		lines := 2
		if n, ok := m.natural[id]; ok && n <= cw {
			lines = 1
		}
		out[id] = box{x, y, cw, lines * s(lyLabelH)}
		return lines * s(lyLabelH)
	}
	for _, c := range categories {
		y, lists := body.y, 0
		for _, r := range c.rows {
			if r.kind == rowList {
				lists++
			}
		}
		for _, r := range c.rows {
			switch r.kind {
			case rowButton, rowCombo:
				ctrl := min(s(lySetCtrlW), w/2)
				tw := w - ctrl - gap
				out[r.title] = box{x, y, tw, s(lyLabelH)}
				h := s(lyLabelH) + caption(r.caption, y+s(lyLabelH), tw)
				ch, open := btnH, btnH
				if r.kind == rowCombo {
					ch, open = s(lyFieldH), s(200) // as high as its list when open
				}
				out[r.control] = box{right - ctrl, y + max(h-ch, 0)/2, ctrl, open}
				y += max(h, ch)
			case rowCheck:
				tw := w
				if r.button != 0 {
					bw := k.widest(r.button)
					tw -= bw + gap
					out[r.button] = box{right - bw, y + s(2), bw, btnH}
				}
				out[r.title] = box{x, y, tw, s(lyCheckH)}
				y += s(lyCheckH) + caption(r.caption, y+s(lyCheckH), tw)
			case rowField:
				out[r.title] = box{x, y, w, s(lyLabelH)}
				y += s(lyLabelH) + s(2)
				fw := w
				if r.button != 0 {
					bw := k.widest(idSetSocketDefault, idSetVaultBrowse)
					fw -= bw + gap
					out[r.button] = box{right - bw, y, bw, btnH}
				}
				out[r.control] = box{x, y + (btnH-s(lyFieldH))/2, fw, s(lyFieldH)}
				y += btnH + s(2)
				y += caption(r.caption, y, w)
			case rowList:
				// The lists share what height there is.
				each := (bottom - btnH - gap - body.y) / lists
				out[r.title] = box{x, y, w, s(lyLabelH)}
				ch := caption(r.caption, y+s(lyLabelH), w)
				top := y + s(lyLabelH) + ch + s(4)
				h := max(each-(top-y)-gap-btnH-s(lySectionGap), s(40))
				out[r.control] = box{x, top, w, h}
				bw := k.widest(r.button, r.button2)
				out[r.button] = box{x, top + h + gap, bw, btnH}
				out[r.button2] = box{x + bw + gap, top + h + gap, bw, btnH}
				y = top + h + gap + btnH
			case rowPane:
				top := y + s(lyLabelH) + s(4)
				by := bottom - btnH
				out[r.caption] = box{x, by - gap - 2*s(lyLabelH), w, 2 * s(lyLabelH)}
				h := max(out[r.caption].y-gap-top, s(40))
				lw := min(s(160), w/2)
				out[r.title] = box{x, y, lw, s(lyLabelH)}
				out[r.detailTitle] = box{x + lw + gap, y, w - lw - gap, s(lyLabelH)}
				out[r.control] = box{x, top, lw, h}
				out[r.detail] = box{x + lw + gap, top, w - lw - gap, h}
				bw, bx := k.widest(r.button, r.button2, r.button3), x
				for _, b := range []uint16{r.button, r.button2, r.button3} {
					out[b] = box{bx, by, bw, btnH}
					bx += bw + gap
				}
			}
			y += s(lySetRowG)
		}
	}
}

// askModeCaption says what the approval mode means, and what saves it needs.
func askModeCaption(mode string, pending bool) string {
	text := approvalCaption(mode)
	if pending {
		return text + " Restart the agent to apply what is saved."
	}
	if mode == approval.ModeOff || mode == "" {
		return text
	}
	return text + " Keys set to Ask before each use always ask."
}

// appFormOf is what [tray] says, as the page has it.
func appFormOf(c config.TrayConfig) appForm {
	f := appForm{lock: c.HotkeyLock, unlock: c.HotkeyUnlock, putty: c.PuTTY, updates: c.CheckUpdates, flash: c.FlashOnUse,
		moba: c.MobaXterm, wsl: c.WSL, mobaOpen: mobaChoice(c.MobaXtermOpen)}
	f.terminal, f.command = terminalChoice(c.Terminal)
	return f
}

// appChange is old with the one thing changed that the control id is about,
// from f, or what is wrong with that and the caption to say so in. A mistake
// in one thing keeps no other from being saved.
func appChange(old config.TrayConfig, f appForm, id uint16) (c config.TrayConfig, caption uint16, problem string) {
	g := appFormOf(old)
	switch id {
	case idAppLock:
		g.lock, caption = f.lock, idAppLockCaption
	case idAppUnlock:
		g.unlock, caption = f.unlock, idAppUnlockCaption
	case idAppTerminal, idAppCommand:
		g.terminal, g.command, caption = f.terminal, f.command, idAppCommandCaption
	case idAppPuTTY:
		g.putty = f.putty
	case idAppMoba:
		g.moba = f.moba
	case idAppMobaOpen:
		g.mobaOpen = f.mobaOpen
	case idAppWSL:
		g.wsl = f.wsl
	case idAppUpdates:
		g.updates = f.updates
	case idAppFlash:
		g.flash = f.flash
	}
	c, problem = g.settings()
	if problem != "" {
		return old, caption, problem
	}
	return c, caption, ""
}

// maxGrantLines keeps the list of remembered approvals to what fits on the
// screen, as wrapped at grantWidth characters.
const (
	maxGrantLines = 18
	grantWidth    = 56
)

// grantsMessage is the remembered approvals as a dialog lists them, and how
// many lines that takes.
func grantsMessage(lines []string) (text string, height int) {
	height = 2
	out := []string{"These may use keys without asking:", ""}
	for i, l := range lines {
		// A name padded with spaces could wrap into what looks like another row.
		l = "• " + strings.Join(strings.Fields(strings.ReplaceAll(l, "  ", " – ")), " ")
		for strings.Contains(l, "– –") {
			l = strings.ReplaceAll(l, "– –", "–")
		}
		n := (len([]rune(l)) + grantWidth) / grantWidth
		if height+n > maxGrantLines {
			out = append(out, "and "+plural(len(lines)-i, "other")+".")
			height++
			break
		}
		out = append(out, l)
		height += n
	}
	return strings.Join(out, "\n"), height
}
