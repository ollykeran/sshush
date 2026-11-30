package tray

import (
	"cmp"
	"crypto/rsa"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/syncdir"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// The main window is where everything the tray does lives: the agent's
// state, starting and stopping it, locking and unlocking a vault, and every
// key, with actions on the one selected, as the TUI's Agent and Vault tabs
// do. The tray's menu only shows the state and opens this. What the window
// shows is worked out here from a MainState, so it is tested on every OS;
// manage_windows.go only draws it.

// Main window item IDs. Esc and the close button send idCancel, which
// closes it.
const (
	idMainAgent = 200 + iota
	idMainAgentToggle
	idMainLock
	idMainSource
	idMainList
	idMainStatus
	idMainAdd
	idMainRemove
	idMainLoad
	idMainAutoload
	idMainSelftest
	idMainDoctor
	idMainThemeLabel
	idMainTheme
	idMainRefresh
	idMainStateIcon
	idMainDetailTitle
	idMainDetailSub
	idMainFpLabel
	idMainFp
	idMainCopyFp
	idMainPubLabel
	idMainPub
	idMainCopyPub
	idMainCertLabel
	idMainCert
	idMainAttachCert
	idMainFromLabel
	idMainFrom
	idMainRename
	idMainStartup
	idMainVersion
	idMainCreateKey
	idMainTabKeys
	idMainTabVault
	idMainTabSettings
	idMainTabActivity
	idMainTabLine
	idMainCreateVault
	idVaultTitle
	idVaultSub
	idVaultOpenFolder
	idVaultCopyPath
	idVaultBackup
	idVaultImport
	idVaultPasswd
	idVaultRecovery
	idMainRestart
	idAutoLockTitle
	idAutoLockSession
	idAutoLockSleep
	idAutoLockIdleLabel
	idAutoLockIdle
	idAutoLockCaption
	// The Vault page's cards: a section header, then each card's title and
	// secondary line; the cards' buttons are above.
	idVaultSecHeader
	idVaultPasswdTitle
	idVaultPasswdCaption
	idVaultRecoveryTitle
	idVaultRecoveryCaption
	idVaultFileHeader
	idVaultFileTitle
	idVaultFileCaption
	idMainOpenFrom
	// Quick unlock, in the Security group.
	idVaultHello
	idVaultSignIn
	idVaultHelloCaption
	// Approval, in the Security group: where its settings are.
	idVaultAskTitle
	idVaultAskCaption
	idVaultAsk
	// The Vault page's facts take two IDs each, from here on; see
	// vaultRowLabel. Nothing may follow this in the list.
	idVaultRows
)

// vaultRowCount is how many facts the Vault page has room for.
const vaultRowCount = 8

// vaultRowLabel and vaultRowValue are the IDs of the Vault page's i-th fact.
func vaultRowLabel(i int) uint16 { return idVaultRows + uint16(2*i) }
func vaultRowValue(i int) uint16 { return idVaultRows + uint16(2*i+1) }

// Styles the main window adds to those in dialog_template.go.
const (
	wsMinimizeBox   = 0x00020000
	wsMaximizeBox   = 0x00010000
	wsThickFrame    = 0x00040000
	wsClipChildren  = 0x02000000
	wsBorder        = 0x00800000
	wsVScroll       = 0x00200000
	lvsReport       = 0x0001
	lvsSingleSel    = 0x0004
	lvsShowSelAlway = 0x0008
	lvsNoSortHeader = 0x8000
	ssIcon          = 0x0003
	ssCenterImage   = 0x0200
	ssNotify        = 0x0100
	ssEditControl   = 0x2000 // breaks a long word as an edit control does
	ssEndEllipsis   = 0x4000
	ssPathEllipsis  = 0x8000
	cbsDropDownList = 0x0003
	esMultiline     = 0x0004
	esAutoVScroll   = 0x0040
	esReadOnly      = 0x0800
	esWantReturn    = 0x1000 // Enter is a new line, not the default button
	bsAutoCheckbox  = 0x0003
	classListView   = "SysListView32"
	wsGroup         = 0x00020000
	bsPushLike      = 0x1000
	classComboBox   = 0x85
	classListBox    = 0x83
	lbsNotify       = 0x0001
	lbsNoIntegral   = 0x0100
)

// mainColumns heads the key list; keyRow fills it in this order. The
// fingerprint, public key and file are in the details pane.
var mainColumns = []string{"Name", "Status", "Ask"}

// buttonGlyphs gives each button its icon: a code point in Windows' icon font,
// Segoe Fluent Icons or, before Windows 11, Segoe MDL2 Assets, which share
// these. The lock, agent and load buttons change icon with what they do; see
// HeaderLock.glyph, agentGlyph and loadGlyph.
var buttonGlyphs = map[uint16]rune{
	idMainAdd:         0xE710, // Add
	idMainCreateKey:   0xE8D7, // Permissions: a key
	idMainRemove:      0xE74D, // Delete
	idMainRename:      0xE8AC, // Rename
	idMainCopyFp:      0xE8C8, // Copy
	idMainCopyPub:     0xE8C8, // Copy
	idKeyCopy:         0xE8C8, // Copy
	idKeyShare:        0xE72D, // Share
	idKeyMore:         0xE712, // More
	idMainAttachCert:  0xEB95, // Certificate
	idMainSelftest:    0xE9D9, // Diagnostic
	idMainDoctor:      0xE95E, // Health
	idMainAudit:       0xE9D5, // CheckList
	idMainRefresh:     0xE72C, // Refresh
	idVaultOpenFolder: 0xE838, // FolderOpen
	idMainOpenFrom:    0xE838, // FolderOpen
	idVaultCopyPath:   0xE8C8, // Copy
	idVaultBackup:     0xE74E, // Save
	idVaultImport:     0xE8B5, // Import
	idMainRestart:     0xE777, // UpdateRestore
	idMainCreateVault: 0xE8F4, // NewFolder
	idVaultPasswd:     0xE8D7, // Permissions: a key
	idVaultRecovery:   0xE895, // Sync
	idActOpenLog:      0xE8E5, // OpenFile
	idMainLogPanel:    0xE90D, // DockRight
	idMainInfo:        0xE946, // Info
	idHostsRefresh:    0xE72C, // Refresh
	idHostsRemove:     0xE74D, // Delete
}

// hasGlyph reports whether the button id shows an icon.
func hasGlyph(id uint16) bool {
	_, ok := buttonGlyphs[id]
	return ok || id == idMainLock || id == idMainAgentToggle || id == idMainLoad
}

// agentGlyph is the start/stop button's icon.
func agentGlyph(a MainActions) rune {
	if a.Start {
		return 0xE768 // Play
	}
	return 0xE71A // Stop
}

// loadGlyph is the load button's icon.
func loadGlyph(a MainActions) rune {
	if a.UnlockKey {
		return 0xE785 // Unlock
	}
	if a.Unload {
		return 0xE898 // Upload: out of the agent
	}
	return 0xE896 // Download: into it
}

// mainTemplate creates the main window's controls. Where they go is
// mainLayout's business, so every item is placed at the origin; the order
// is the tab order, which follows the reading order: header,
// tabs, the Keys page's command bar, list and details, the Vault page,
// footer.
func mainTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	const tab = bsAutoRadio | bsPushLike
	btn := func(id uint16, text string) dlgItem {
		return dlgItem{style: stop, id: id, class: classButton, text: text}
	}
	label := func(id uint16, style uint32, text string) dlgItem {
		return dlgItem{style: wsChild | wsVisible | ssNoPrefix | style, id: id, class: classStatic, text: text}
	}
	field := func(id uint16, style uint32) dlgItem {
		return dlgItem{style: stop | esReadOnly | style, exStyle: wsExClientEdge, id: id, class: classEdit}
	}
	items := []dlgItem{
		// Header.
		label(idMainStateIcon, ssIcon|ssCenterImage, ""),
		label(idMainAgent, ssEndEllipsis, ""),
		label(idMainSource, ssPathEllipsis, ""),
		// A screen reader names a control by the label before it, or its text.
		{style: wsChild | ssNoPrefix, id: idMainProfileLabel, class: classStatic, text: "Profile"},
		{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idMainProfile, class: classComboBox},
		btn(idMainLock, "&Lock vault"),
		btn(idMainRestart, "Restart agent"),
		btn(idMainAgentToggle, "&Stop agent"),
		// The page tabs: radio buttons, so that a screen reader says which is
		// chosen and the arrow keys go between them, drawn as Windows 11's top
		// navigation is. A tab control takes no dark theme. A line runs under
		// them.
		{style: stop | wsGroup | tab, id: idMainTabKeys, class: classButton, text: "&Keys"},
		{style: stop | tab, id: idMainTabVault, class: classButton, text: "&Vault"},
		{style: stop | tab, id: idMainTabActivity, class: classButton, text: "A&ctivity"},
		{style: stop | tab, id: idMainTabHosts, class: classButton, text: "Known hos&ts"},
		{style: stop | tab, id: idMainTabSettings, class: classButton, text: "Settin&gs"},
		label(idMainTabLine, 0, ""),
		// The Keys page's command bar. Add ends the tabs' group.
		{style: stop | wsGroup, id: idMainAdd, class: classButton, text: "&Add keys…"},
		btn(idMainCreateKey, "Create ke&y…"),
		btn(idMainAudit, auditLabel(nil)),
		btn(idMainRefresh, "Refresh"),
		// The list, and the filter it has when it is long.
		{style: wsChild, id: idMainFilterLabel, class: classStatic, text: "Filter"},
		{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: idMainFilter, class: classEdit},
		{style: stop | wsBorder | lvsReport | lvsSingleSel | lvsShowSelAlway | lvsNoSortHeader, id: idMainList, className: classListView, text: "Keys"},
		// Details.
		label(idMainDetailTitle, ssEndEllipsis, ""),
		label(idMainDetailSub, ssEndEllipsis, ""),
		btn(idKeyCopy, "Copy key"),
		btn(idMainLoad, "L&oad"),
		btn(idMainRename, "Rena&me…"),
		btn(idKeyShare, "Share ▾"),
		btn(idKeyMore, "More ▾"),
		btn(idMainRemove, "&Remove…"),
		// Two views of the key, chosen as the pages are.
		{style: stop | wsGroup | tab, id: idKeyTabDetails, class: classButton, text: "&Details"},
		{style: stop | tab, id: idKeyTabData, class: classButton, text: "Key data"},
		{style: stop | wsGroup | bsAutoCheckbox, id: idKeyAsk, class: classButton, text: "Ask before each use"},
		label(idKeyAskCaption, ssEndEllipsis, ""),
		{style: stop | bsAutoCheckbox, id: idKeyNotify, class: classButton, text: "Noti&fy when used"},
		{style: stop | bsAutoCheckbox, id: idKeyAutoload, class: classButton, text: "Load when the vault is u&nlocked"},
		label(idKeyTagsLabel, 0, "Tags"),
		{style: stop | esAutoHScroll, exStyle: wsExClientEdge, id: idKeyTags, class: classEdit},
		label(idKeyExpiresLabel, 0, "Replace on"),
		{style: stop | esAutoHScroll, exStyle: wsExClientEdge, id: idKeyExpires, class: classEdit},
		label(idKeyError, ssEndEllipsis, ""),
		label(idKeyNotesLabel, ssEndEllipsis, "Notes (kept unencrypted)"),
		{style: stop | wsBorder | wsVScroll | esMultiline | esAutoVScroll | esWantReturn, id: idKeyNotes, class: classEdit},
		btn(idKeySave, "Save"),
		label(idMainFpLabel, 0, "Fingerprint"),
		field(idMainFp, esAutoHScroll),
		btn(idMainCopyFp, "Copy"),
		label(idMainPubLabel, 0, "Public key"),
		field(idMainPub, esMultiline|esAutoVScroll),
		btn(idMainCopyPub, "Co&py"),
		label(idMainCertLabel, 0, "Certificate and use"),
		field(idMainCert, esMultiline|esAutoVScroll),
		btn(idMainAttachCert, "Attach…"),
		label(idMainFromLabel, 0, "Added from"),
		label(idMainFrom, ssPathEllipsis, ""),
		btn(idMainOpenFrom, "Show in E&xplorer"),
	}
	// The Vault page, hidden until its tab is chosen.
	hiddenBtn := func(id uint16, text string) dlgItem {
		return dlgItem{style: wsChild | wsTabStop, id: id, class: classButton, text: text}
	}
	hiddenLabel := func(id uint16, style uint32, text string) dlgItem {
		return dlgItem{style: wsChild | ssNoPrefix | style, id: id, class: classStatic, text: text}
	}
	items = append(items, hiddenLabel(idVaultTitle, ssEndEllipsis, ""), hiddenLabel(idVaultSub, 0, ""))
	for i := range vaultRowCount {
		items = append(items, hiddenLabel(vaultRowLabel(i), ssEndEllipsis, ""), hiddenLabel(vaultRowValue(i), ssPathEllipsis, ""))
	}
	// The Vault page's primary button, then its facts' buttons, then its
	// cards, in reading order.
	items = append(items,
		hiddenBtn(idMainCreateVault, "Create vault…"),
		hiddenBtn(idVaultOpenFolder, "Show in E&xplorer"),
		hiddenBtn(idVaultCopyPath, "Copy path"),
		hiddenLabel(idVaultSecHeader, ssEndEllipsis, "Security"),
		hiddenLabel(idVaultPasswdTitle, ssEndEllipsis, "Passphrase"),
		hiddenLabel(idVaultPasswdCaption, ssEndEllipsis, ""),
		hiddenBtn(idVaultPasswd, "Change…"),
		hiddenLabel(idVaultRecoveryTitle, ssEndEllipsis, "Recovery phrase"),
		hiddenLabel(idVaultRecoveryCaption, ssEndEllipsis, ""),
		hiddenBtn(idVaultRecovery, "Ne&w phrase…"),
		dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: idVaultHello, class: classButton, text: helloLabel},
		dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: idVaultSignIn, class: classButton, text: "Unlock automatically when I sign in"},
		hiddenLabel(idVaultHelloCaption, ssEndEllipsis, ""),
		hiddenLabel(idVaultAskTitle, ssEndEllipsis, "Approval"),
		hiddenLabel(idVaultAskCaption, ssEndEllipsis, ""),
		hiddenBtn(idVaultAsk, "Open Activity"),
		// Auto-lock.
		hiddenLabel(idAutoLockTitle, ssEndEllipsis, "Auto-lock"),
		hiddenLabel(idAutoLockCaption, ssEndEllipsis, ""),
		dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: idAutoLockSession, class: classButton, text: "Lock when Windows locks"},
		dlgItem{style: wsChild | wsTabStop | bsAutoCheckbox, id: idAutoLockSleep, class: classButton, text: "Lock when the PC sleeps"},
		hiddenLabel(idAutoLockIdleLabel, ssEndEllipsis, "Lock after no input"),
		dlgItem{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idAutoLockIdle, class: classComboBox},
		hiddenLabel(idVaultFileHeader, ssEndEllipsis, "Backup"),
		hiddenLabel(idVaultFileTitle, ssEndEllipsis, "Vault file"),
		hiddenLabel(idVaultFileCaption, ssEndEllipsis, ""),
		hiddenBtn(idVaultBackup, "&Back up…"),
		hiddenBtn(idVaultImport, "Import…"),
	)
	items = append(items, activityTemplate(hiddenBtn, hiddenLabel)...)
	items = append(items, hostsTemplate(hiddenBtn, hiddenLabel)...)
	items = append(items, settingsTemplate(hiddenBtn, hiddenLabel)...)
	items = append(items, []dlgItem{
		// Status and footer.
		label(idMainStatus, ssEndEllipsis, ""),
		btn(idMainSelftest, "Run s&elftest"),
		btn(idMainDoctor, "Doctor…"),
		btn(idMainLogPanel, "Show log"),
		btn(idMainInfo, "Info…"),
		label(idMainVersion, ssEndEllipsis, ""),
	}...)
	style := uint32(wsPopup | wsCaption | wsSysMenu | wsMinimizeBox | wsMaximizeBox | wsThickFrame | wsClipChildren |
		dsSetFont | dsSetForeground | dsCenter)
	return buildTemplate(style, 520, 320, "sshush", "Segoe UI", 9, items)
}

// settingsTemplate is the Settings page's controls, hidden until its tab is
// chosen, in reading order: the left column, then the right.
func settingsTemplate(btn func(uint16, string) dlgItem, label func(uint16, uint32, string) dlgItem) []dlgItem {
	edit := func(id uint16) dlgItem {
		return dlgItem{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: id, class: classEdit}
	}
	list := func(id uint16) dlgItem {
		return dlgItem{style: wsChild | wsTabStop | wsVScroll | wsBorder | lbsNotify | lbsNoIntegral, id: id, class: classListBox}
	}
	return []dlgItem{
		label(idSetAgentHeader, ssEndEllipsis, "Agent"),
		label(idSetTypeTitle, ssEndEllipsis, "The agent serves"),
		label(idSetTypeCaption, ssEndEllipsis, ""),
		{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idSetType, class: classComboBox},
		label(idSetSocketTitle, ssEndEllipsis, "Agent pipe"),
		edit(idSetSocket),
		btn(idSetSocketDefault, "Use default"),
		label(idSetSocketCaption, ssEndEllipsis, ""),
		{style: wsChild | wsTabStop | bsAutoCheckbox, id: idSetPageant, class: classButton, text: "Also answer as Pageant"},
		label(idSetPageantCaption, ssEndEllipsis, ""),
		{style: wsChild | wsTabStop | bsAutoCheckbox, id: idSetCygwin, class: classButton, text: "Also answer Git Bash (Cygwin socket)"},
		label(idSetCygwinCaption, ssEndEllipsis, ""),
		{style: wsChild | wsTabStop | bsAutoCheckbox, id: idSetCards, class: classButton, text: "Show smartcard certificates"},
		label(idSetCardsCaption, ssEndEllipsis, ""),
		label(idSetVaultHeader, ssEndEllipsis, "Vault"),
		label(idSetVaultTitle, ssEndEllipsis, "Vault file"),
		edit(idSetVaultPath),
		btn(idSetVaultBrowse, "Browse…"),
		label(idSetVaultCaption, ssEndEllipsis, ""),
		label(idSetTrayHeader, ssEndEllipsis, "This app"),
		btn(idSetMore, "More settings…"),
		// The label's mnemonic moves the focus to the drop-down after it.
		{style: wsChild, id: idMainThemeLabel, class: classStatic, text: "T&heme"},
		{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idMainTheme, class: classComboBox},
		{style: wsChild | wsTabStop | bsAutoCheckbox, id: idMainStartup, class: classButton, text: "Start at sign-&in"},
		btn(idSetWSL, "WSL…"),
		btn(idSetWizard, "Run setup again…"),
		label(idSetKeysHeader, ssEndEllipsis, "Key files"),
		label(idSetKeysCaption, ssEndEllipsis, ""),
		list(idSetKeysList),
		btn(idSetKeysAdd, "Add files…"),
		btn(idSetKeysRemove, "Remove"),
		label(idSetDirsHeader, ssEndEllipsis, "Search folders"),
		label(idSetDirsCaption, ssEndEllipsis, ""),
		list(idSetDirsList),
		btn(idSetDirsAdd, "Add folder…"),
		btn(idSetDirsRemove, "Remove"),
		label(idLogHeader, ssEndEllipsis, "Logging"),
		label(idLogLevelLabel, ssEndEllipsis, "Record what the agent does"),
		{style: wsChild | wsTabStop | wsVScroll | cbsDropDownList, id: idLogLevel, class: classComboBox},
		{style: wsChild | wsTabStop | bsAutoCheckbox, id: idLogShow, class: classButton, text: "Show the log beside this window"},
		btn(idSetDiscard, "Discard changes"),
		btn(idSetSave, "Save"),
	}
}

// Tone colours the agent's state in the header.
type Tone int

// The header's tones, after Windows' own status colours.
const (
	ToneNeutral Tone = iota // an agent sshush does not own: nothing to judge
	ToneGood                // serving keys
	ToneWarn                // a locked vault: running, but serving nothing
	ToneBad                 // nothing answers
)

// headerOf is the header's tone and state icon for s. The icon is the tray's
// own, so the window and the notification area agree.
func headerOf(s MainState) (Tone, Icon) {
	switch {
	case !s.Reachable:
		return ToneBad, IconUnreachable
	case s.isVault() && s.Backend.VaultLocked:
		return ToneWarn, IconLocked
	case s.isVault():
		return ToneGood, IconUnlocked
	case s.Backend.SpeaksOps:
		return ToneGood, IconKeys
	}
	return ToneNeutral, IconKeys
}

// MainState is what the main window last learned about the agent and the
// keys it can show.
type MainState struct {
	// Managed reports that sshush starts and stops this agent.
	Managed bool
	// Reachable reports that an agent answered; Backend is what it said.
	Reachable bool
	Backend   agent.Backend
	// Keys is what the agent serves, for an agent that is not a vault.
	Keys []*sshagent.Key
	// Pending is the key files such an agent could not load.
	Pending []agent.PendingKey
	// Policies is what must be asked before keys are used, by fingerprint;
	// nil when the agent does not say: it is locked, or keeps none.
	Policies map[string]agent.KeyPolicy
	// Constraints is where keys are constrained to be used, by fingerprint.
	Constraints map[string][]string
	// Hosts is the hosts keys are offered to, by fingerprint.
	Hosts map[string]agent.KeyHosts
	// Meta is what is kept of keys, by fingerprint; nil when the agent does
	// not say: it is locked, or keeps nothing.
	Meta map[string]agent.KeyMeta
	// Profiles are the config's, when there is a choice, and Profile the one
	// the agent serves.
	Profiles []string
	Profile  string
	// Synced names what syncs the vault's folder, and Conflicts are the copies
	// of the vault there that can be merged into it.
	Synced    string
	Conflicts []string
	// KeyFiles maps the fingerprints of the files in [agent].key_paths to
	// the files, for an agent that is not a vault.
	KeyFiles map[string]string
	// Listed is the vault's contents, when there is a vault to list: the
	// agent's, or with no agent the configured file. Valid when ListErr is
	// nil, and only when Listing is set.
	Listing bool
	Listed  vaultops.ListResult
	ListErr error
	// ConfiguredVault is the vault file config names, resolved; "" for none.
	ConfiguredVault string
	// VaultFile is the vault file listed when the agent does not serve it:
	// ConfiguredVault, or with none where the tray would create one.
	VaultFile string
	// ConfigIsVault reports that config has the agent serve a vault, which
	// is what it does once restarted, whatever the running one does now.
	ConfigIsVault bool
	// VaultAside reports that Listed is a vault the agent does not serve:
	// one read from its file while the agent serves key files, so it can be
	// created and looked after before the agent is switched to it. The
	// Keys page then shows the agent's keys, and only the Vault page the vault.
	VaultAside bool
	// FileFound reports that the listed vault's file is on this PC, and
	// FileSize and FileModTime are what it says about itself.
	FileFound   bool
	FileSize    int64
	FileModTime time.Time
	// Hello is how quick unlock stands, and HelloMethod the method that asks
	// the user that this PC has, or "".
	Hello       vaultops.HelloStatus
	HelloMethod quickunlock.Method
}

// ProbeMain asks the agent what it is and what it holds, and lists the vault
// when there is one: the agent's own, or the configured file when no agent
// answers.
func ProbeMain(env vaultops.Env) MainState {
	s := MainState{Managed: !env.AgentUnmanaged}
	if snap := Probe(env.SocketPath); snap.Err == nil {
		s.Reachable, s.Backend, s.Keys, s.Pending = true, snap.Backend, snap.Keys, snap.Pending
	}
	if s.Reachable && s.Backend.SpeaksOps {
		if session, err := agent.Open(env.SocketPath); err == nil {
			s.Policies, _ = session.KeyPolicies()
			s.Constraints, _ = session.KeyConstraints()
			s.Hosts, _ = session.KeyHosts()
			s.Meta, _ = session.KeyMeta()
			session.Close()
		}
	}
	if s.Reachable && !s.isVault() {
		s.KeyFiles = keyFiles()
	}
	if env.VaultPath != "" {
		s.ConfiguredVault = vault.ResolveToFile(utils.ExpandHomeDirectory(env.VaultPath))
	}
	s.probeProfiles()
	s.ConfigIsVault = env.AgentVaultPath != ""
	s.Hello = vaultops.Hello(env)
	if s.isVault() {
		s.HelloMethod, _ = vaultops.HelloMethod(env)
	}
	switch {
	case s.isVault() || (!s.Reachable && s.ConfigIsVault):
		s.Listing = true
		s.Listed, s.ListErr = vaultops.List(env)
	case env.AgentUnmanaged && env.VaultPath == "":
		// An agent sshush does not run, and no vault to look after.
	default:
		// The agent serves key files, or would: the vault is read from
		// its file, where it is or would be created.
		s.Listing, s.VaultAside = true, true
		venv := vaultEnv(env)
		s.VaultFile = vault.ResolveToFile(utils.ExpandHomeDirectory(venv.VaultPath))
		s.Listed, s.ListErr = vaultops.List(venv)
	}
	if s.hasVault() {
		if fi, err := os.Stat(s.Listed.VaultPath); err == nil && fi.Mode().IsRegular() {
			s.FileFound, s.FileSize, s.FileModTime = true, fi.Size(), fi.ModTime()
			s.Synced = syncdir.Provider(s.Listed.VaultPath)
			s.Conflicts, _ = vaultops.Conflicts(s.Listed.VaultPath)
		}
	}
	return s
}

func (s MainState) isVault() bool { return s.Reachable && s.Backend.Mode == "vault" }

// needsVault reports that the vault this agent serves, or would, has not
// been created yet.
func (s MainState) needsVault() bool {
	return s.noVaultYet() && !s.VaultAside
}

// noVaultYet reports that there is no vault at the vault path yet, whether
// or not the agent serves it.
func (s MainState) noVaultYet() bool {
	return s.Listing && s.ListErr == nil && !s.Listed.Initialized
}

// hasVault reports that there is a vault to show on the Vault page, whether
// or not the agent serves it.
func (s MainState) hasVault() bool {
	return s.Listing && s.ListErr == nil && s.Listed.Initialized
}

// open reports whether the agent can be asked to change its keys now.
func (s MainState) open() bool { return s.Reachable && !(s.isVault() && s.Backend.VaultLocked) }

// showsVault reports whether the list shows a vault's identities, rather
// than the keys of an agent that is not a vault.
func (s MainState) showsVault() bool {
	return s.hasVault() && !s.VaultAside
}

// agentView is s as the Keys page sees it: without a vault the agent does
// not serve, whose state is the Vault page's business.
func (s MainState) agentView() MainState {
	if s.VaultAside {
		s.Listing, s.VaultAside, s.Listed, s.ListErr = false, false, vaultops.ListResult{}, nil
	}
	return s
}

// Rows is what the list shows: a vault's identities, or the keys an agent
// that is not a vault holds, all of them loaded. Loaded keys come first, in
// the order they were listed, then the rest, which the window greys.
func (s MainState) Rows() []vaultops.IdentityView {
	if s.showsVault() {
		rows := slices.Clone(s.Listed.Identities)
		slices.SortStableFunc(rows, func(a, b vaultops.IdentityView) int {
			return cmp.Compare(loadRank(a.Loaded), loadRank(b.Loaded))
		})
		return rows
	}
	if !s.Reachable || s.isVault() {
		return nil
	}
	rows := make([]vaultops.IdentityView, 0, len(s.Keys))
	certs := map[string][][]byte{}
	for _, k := range s.Keys {
		if cert := agent.CertOf(k); cert != nil {
			fp := agent.KeyFingerprint(cert)
			certs[fp] = append(certs[fp], k.Blob)
		}
	}
	for _, k := range agent.WithoutCertificates(s.Keys) {
		row := vaultops.IdentityView{Comment: k.Comment, KeyType: k.Format, Loaded: vaultops.LoadYes, PublicKey: k.Blob}
		if pub, err := ssh.ParsePublicKey(k.Blob); err == nil {
			row.Fingerprint = agent.KeyFingerprint(pub)
			row.Certificates = certs[row.Fingerprint]
			if agent.CertOf(pub) != nil { // with no key beside it
				base := agent.BaseKey(pub)
				row.PublicKey, row.KeyType = base.Marshal(), base.Type()
			}
		}
		row.Filepath = s.KeyFiles[row.Fingerprint]
		if p := s.pendingFor(row.Fingerprint); p != nil {
			// Listed already (deferred), but it needs its passphrase to sign.
			row.NeedsPassphrase, row.Filepath = true, p.Path
		}
		rows = append(rows, row)
	}
	for _, p := range s.Pending {
		if p.Reason != agent.PendingEncrypted || p.Deferred {
			continue
		}
		row := vaultops.IdentityView{Comment: p.Name(), Loaded: vaultops.LoadNo, Filepath: p.Path, NeedsPassphrase: true}
		if p.PublicKey != nil {
			row.PublicKey, row.Fingerprint, row.KeyType = p.PublicKey.Marshal(), p.Fingerprint(), p.PublicKey.Type()
		}
		rows = append(rows, row)
	}
	return rows
}

// pendingFor is the pending key with fingerprint fp, or nil.
func (s MainState) pendingFor(fp string) *agent.PendingKey {
	for i, p := range s.Pending {
		if fp != "" && p.Fingerprint() == fp {
			return &s.Pending[i]
		}
	}
	return nil
}

// filterFrom is how many keys the list has before it can be filtered.
const filterFrom = 8

// filterRows is the rows that have every word of filter somewhere in their
// name, type, fingerprint, file or tags.
func filterRows(s MainState, rows []vaultops.IdentityView, filter string) []vaultops.IdentityView {
	words := strings.Fields(strings.ToLower(filter))
	if len(words) == 0 {
		return rows
	}
	var out []vaultops.IdentityView
	for _, id := range rows {
		text := strings.ToLower(strings.Join(append([]string{identityName(id), keyTypeLabel(id), id.Fingerprint, id.Filepath}, s.Meta[id.Fingerprint].Tags...), "\n"))
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) }) {
			out = append(out, id)
		}
	}
	return out
}

// loadRank orders rows: loaded, then unknown, then not loaded.
func loadRank(l vaultops.LoadState) int {
	switch l {
	case vaultops.LoadYes:
		return 0
	case vaultops.LoadUnknown:
		return 1
	}
	return 2
}

// Dimmed reports whether the list greys a row: a key the agent is not
// serving, so ssh cannot use it now.
func Dimmed(id vaultops.IdentityView) bool { return id.Loaded != vaultops.LoadYes }

// MainActions says which of the window's buttons do anything.
type MainActions struct {
	Add, Remove, Load, Unload, Autoload bool
	Rename, Copy                        bool
	// AttachCert gives the selected key a certificate.
	AttachCert                bool
	Lock, Unlock, CreateVault bool
	// UnlockKey asks for the selected key file's passphrase and gives the
	// agent the key: it is waiting for one.
	UnlockKey bool
	// ExportPPK writes the selected key's file as a PuTTY .ppk.
	ExportPPK   bool
	Start, Stop bool
}

// mainActions works out MainActions for a state and the selected row, sel,
// or nil when none is selected. Every change goes through the running agent,
// so with none answering, or a locked vault, only Start or Unlock is offered.
// Remove, Load and Autoload are vault operations; an agent that is not a
// vault can only take a key out of memory.
func mainActions(s MainState, sel *vaultops.IdentityView) MainActions {
	inVault := s.isVault()
	a := MainActions{
		Add:         s.open() && !s.needsVault(),
		Lock:        inVault && !s.Backend.VaultLocked && !s.needsVault(),
		Unlock:      inVault && s.Backend.VaultLocked,
		CreateVault: s.needsVault(),
		Start:       s.Managed && !s.Reachable && !s.needsVault(), // a vault agent needs its vault
		Stop:        s.Managed && s.Reachable,
	}
	// Copying a public key needs nothing from the agent.
	a.Copy = sel != nil && len(sel.PublicKey) > 0
	// Exporting reads the key file, which needs no agent either.
	a.ExportPPK = sel != nil && sel.Filepath != "" && utils.LocalPath(sel.Filepath) != ""
	if sel != nil && sel.NeedsPassphrase && s.open() && sel.Filepath != "" {
		a.UnlockKey = true
		return a
	}
	if sel == nil || !s.open() || sel.Fingerprint == "" {
		return a
	}
	a.Unload = sel.Loaded == vaultops.LoadYes
	a.AttachCert = s.Backend.SpeaksOps
	if inVault {
		a.Remove = true
		a.Load = sel.Loaded == vaultops.LoadNo
		a.Autoload = true
		a.Rename = true
	} else {
		// Renaming a key the agent holds rewrites its file, which only an
		// agent sshush runs can say where to find.
		a.Rename = s.Backend.SpeaksOps
	}
	return a
}

// restartReason says why the agent should restart to do what config says
// now, or "" when it need not. pending reports that settings were saved
// since the agent started, which only the window knows; a change of what the
// agent serves shows in the state itself.
func restartReason(s MainState, pending bool) string {
	switch {
	case !s.Managed || !s.Reachable:
		return ""
	case s.ConfigIsVault && !s.isVault():
		return "The settings now have the agent serve the vault. Restart the agent to switch to it."
	case !s.ConfigIsVault && s.isVault():
		return "The settings now have the agent serve key files. Restart the agent to switch to them."
	case pending:
		return "The settings changed since the agent started. Restart the agent to apply them."
	}
	return ""
}

// canRestart reports whether the agent can be restarted from here.
func canRestart(s MainState) bool { return s.Managed && s.Reachable }

// agentToggleLabel names the start/stop button by what pressing it does.
func agentToggleLabel(a MainActions) string {
	if a.Start {
		return "&Start agent"
	}
	return "&Stop agent"
}

// keyRow renders one row in mainColumns order.
func keyRow(s MainState, id vaultops.IdentityView) []string {
	return []string{identityName(id), statusLabel(id), askLabel(s.Policies, id.Fingerprint)}
}

// identityName names a key by its comment, else its type.
func identityName(id vaultops.IdentityView) string {
	if id.Comment != "" {
		return id.Comment
	}
	return keyTypeLabel(id) + " key"
}

// keyTypeLabel names a key's algorithm as people say it, with its size where
// that varies: "ED25519", "RSA 3072", "ECDSA P-256".
func keyTypeLabel(id vaultops.IdentityView) string {
	pub, err := ssh.ParsePublicKey(id.PublicKey)
	if err != nil {
		if id.KeyType == "" || id.KeyType == "?" {
			return "Unknown"
		}
		return id.KeyType
	}
	switch t := pub.Type(); t {
	case ssh.KeyAlgoED25519:
		return "ED25519"
	case ssh.KeyAlgoSKED25519:
		return "ED25519-SK"
	case ssh.KeyAlgoSKECDSA256:
		return "ECDSA-SK"
	case ssh.KeyAlgoECDSA256:
		return "ECDSA P-256"
	case ssh.KeyAlgoECDSA384:
		return "ECDSA P-384"
	case ssh.KeyAlgoECDSA521:
		return "ECDSA P-521"
	case ssh.KeyAlgoRSA:
		if c, ok := pub.(ssh.CryptoPublicKey); ok {
			if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
				return fmt.Sprintf("RSA %d", k.N.BitLen())
			}
		}
		return "RSA"
	default:
		return t
	}
}

// statusLabel says whether the agent serves a key.
func statusLabel(id vaultops.IdentityView) string {
	if id.NeedsPassphrase {
		return "Needs passphrase"
	}
	switch id.Loaded {
	case vaultops.LoadYes:
		return "Loaded"
	case vaultops.LoadNo:
		return "Not loaded"
	}
	return "Unknown"
}

// DetailView is what the details pane shows for the selected key.
type DetailView struct {
	Title, Sub  string
	Fingerprint string
	// PublicKey is the key as a line of authorized_keys, comment included:
	// what a server or a forge wants pasted.
	PublicKey string
	// From is where the key was added from: its environment, Windows or
	// which WSL distro, and its path there.
	From string
	// FromReveal is a Windows path to that file for Explorer to show, or
	// empty when there is none.
	FromReveal string
	// FromLinux is the Linux path of a key added from WSL by a client too
	// old to record the distro, which the window looks for in each distro.
	FromLinux string
	// Certificate describes the key's certificates and where it is constrained
	// to be used, a line for each thing.
	Certificate []string
	// Empty reports that nothing is selected, and the fields are hidden.
	Empty bool
}

// setSource fills the From fields from src.
func (d *DetailView) setSource(src utils.Source) {
	d.From = src.Display
	if src.Env != "" {
		d.From = src.Env + " · " + src.Display
	}
	d.FromReveal, d.FromLinux = src.Reveal, src.Linux
}

// withDistro is d for a key FromLinux names, found in WSL distro distro.
func (d DetailView) withDistro(distro string) DetailView {
	unc := `\\wsl.localhost\` + distro + strings.ReplaceAll(d.FromLinux, "/", `\`)
	d.setSource(utils.KeySource(unc))
	return d
}

// detailOf describes sel, or with nil the pane's empty state for s.
func detailOf(s MainState, sel *vaultops.IdentityView) DetailView {
	if sel == nil {
		d := DetailView{Empty: true, Title: "No key selected"}
		if len(s.Rows()) > 0 {
			d.Sub = "Select a key to see its fingerprint and public key."
		}
		return d
	}
	inVault := s.showsVault()
	d := DetailView{Title: identityName(*sel), Fingerprint: sel.Fingerprint, PublicKey: authorizedLine(*sel)}
	parts := []string{keyTypeLabel(*sel)}
	if h := metaOf(s, sel).Hardware; h != nil {
		parts = append(parts, h.String())
	}
	switch sel.Loaded {
	case vaultops.LoadYes:
		parts = append(parts, "loaded in the agent")
	case vaultops.LoadNo:
		parts = append(parts, "not loaded")
	}
	if inVault {
		if sel.Autoload {
			parts = append(parts, "loads when the vault is unlocked")
		} else {
			parts = append(parts, "loads only when you ask")
		}
	}
	if on := metaOf(s, sel).RetireOn; on != "" { // first, not to be cut off
		parts = slices.Insert(parts, 0, "to be removed on "+on)
	}
	d.Sub = strings.Join(parts, " · ")
	d.Certificate = certificateLines(*sel, s.Constraints[sel.Fingerprint], time.Now())
	if line := hostsLine(s.Hosts[sel.Fingerprint]); line != "" {
		d.Certificate = append(d.Certificate, line)
	}
	for _, line := range hygiene.MetaLines(dataMeta(metaOf(s, sel)), time.Now()) {
		d.Certificate = append(d.Certificate, audit.Clean(line))
	}
	switch {
	case sel.Filepath != "":
		d.setSource(utils.KeySource(sel.Filepath))
	case inVault:
		d.From = "Not recorded"
	default:
		d.From = "Not known: the agent does not say"
	}
	if d.Fingerprint == "" {
		d.Fingerprint = "The key does not parse"
	}
	return d
}

// certificateLines describes id's certificates, and the destinations it is
// constrained to.
func certificateLines(id vaultops.IdentityView, destinations []string, now time.Time) []string {
	var lines []string
	for _, blob := range id.Certificates {
		if cert := agent.CertOf(&sshagent.Key{Blob: blob}); cert != nil {
			lines = append(lines, agent.CertLines(cert, now)...)
		}
	}
	if len(lines) == 0 {
		lines = []string{"None"}
	}
	if len(destinations) > 0 {
		lines = append(lines, "Key only for: "+strings.Join(destinations, ", "))
	}
	return lines
}

// authorizedLine is id's public key as one authorized_keys line, or "".
func authorizedLine(id vaultops.IdentityView) string {
	pub, err := ssh.ParsePublicKey(id.PublicKey)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if c := strings.TrimSpace(id.Comment); c != "" {
		line += " " + c
	}
	return line
}

// sourceLine says where the listed keys come from.
func sourceLine(s MainState) string {
	switch {
	case s.showsVault() && s.Listed.VaultPath != "":
		return "Vault: " + utils.DisplayPath(s.Listed.VaultPath)
	case s.Reachable && !s.isVault():
		return "Keys in the agent's memory"
	}
	return ""
}

// mainStatus says what the window shows, or why it shows nothing, and
// whether that is a problem.
func mainStatus(s MainState) (text string, isErr bool) {
	s = s.agentView()
	locked := s.isVault() && s.Backend.VaultLocked
	switch {
	case s.needsVault():
		return "There is no vault yet. Create one on the Vault tab to keep your keys encrypted in a single file.", false
	case locked && vaultops.CodeOf(s.ListErr) == vaultops.CodeVaultLocked:
		return "The vault is locked. Unlock it on the Vault tab to see what it holds.", false
	case s.ListErr != nil:
		return describeLine(s.ListErr), true
	case s.Reachable && !s.isVault():
		return plural(len(agent.WithoutCertificates(s.Keys)), "key") + " in the agent.", false
	case !s.Reachable && !s.showsVault():
		if s.Managed {
			return "The agent is not running. Start it to use your keys.", false
		}
		return "The agent is not reachable. It is not one sshush starts; check the program that provides it.", true
	case !s.Listed.Initialized:
		return "There is no vault yet. Create one on the Vault tab to keep your keys encrypted in a single file.", false
	}
	n := len(s.Listed.Identities)
	if n == 1 {
		text = "1 key in the vault"
	} else {
		text = fmt.Sprintf("%d keys in the vault", n)
	}
	switch {
	case !s.Reachable:
		return text + ". Start the agent to use or change them.", false
	case locked:
		return text + ". The vault is locked: unlock it on the Vault tab to use or change them.", false
	}
	return text + ".", false
}

// describeLine is describe on one line, for the status line.
func describeLine(err error) string {
	if hint := vaultops.HintOf(err); hint != "" {
		return err.Error() + ". " + hint
	}
	return err.Error()
}
