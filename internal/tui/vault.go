package tui

import (
	"errors"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	zone "github.com/lrstanley/bubblezone"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secretinput"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// vaultIdentityRow is one row of the vault identity table, already formatted for display.
type vaultIdentityRow struct {
	fingerprint string
	loaded      string // "yes"/"no"/"n/a"
	autoload    bool
	comment     string
	keyType     string
	keyFile     string // display path the key was added from, or "-"
	meta        agent.KeyMeta
}

// vaultIdentitiesMsg reports the result of listing vault identities. When err is nil
// and initialized is false, the vault file at vaultPath does not exist yet (not an
// error state: this is the normal pre-init condition). vaultPath is where the listing
// came from: the running agent's own vault file when the agent answered, which need
// not be the configured one or even on this machine. locked means the listing was
// refused because the vault is locked and there is no vault file here to read instead.
type vaultIdentitiesMsg struct {
	rows        []vaultIdentityRow
	initialized bool
	vaultPath   string
	locked      bool
	err         error
}

// vaultOpResultMsg reports the result of an add/remove/load/autoload/unlock/lock op.
type vaultOpResultMsg struct {
	status string
	err    error
}

// vaultInitResultMsg reports the result of initializing a vault. mnemonic is non-empty
// only when recovery was generated (the caller must show it once and never store it
// anywhere but recoveryFile).
type vaultInitResultMsg struct {
	mnemonic     []byte // in secure memory
	recoveryFile string
	err          error
}

// Button action ids, stable across renders even though which ids are visible
// (and at which row) varies with state — see visibleButtons/syncButtons.
const (
	vBtnInit = iota
	vBtnAdd
	vBtnRemove
	vBtnLoad
	vBtnAutoloadOn
	vBtnAutoloadOff
	vBtnUnlock
	vBtnRecovery
	vBtnLock
)

const (
	vaultFocusTable = iota
	vaultFocusButtons
)

// VaultScreen is the vault tab: identity table, init/add/remove/load/autoload/unlock/lock actions.
// Registered when the configured agent backend mode is vault, or once the running agent
// reports that it is one (see NewTUI and Skeleton.ensureVaultPage).
type VaultScreen struct {
	sk         *Skeleton
	configPath string
	socketPath string
	vaultPath  string // configured vault file; "" when only the agent knows where its vault is
	listedPath string // vault file the last listing came from, as whoever answered names it

	table      table.Model
	buttons    ButtonRow
	zonePrefix string

	// addAutoload is the autoload setting the pending add will use. The file
	// selector round-trips through its own messages, so the choice made when
	// the picker opened has to be remembered until a file comes back.
	addAutoload bool

	rows             []vaultIdentityRow
	vaultInitialized bool

	fileSelector *FileSelector

	passInput      secretinput.Model
	showPass       bool
	passAction     string // "init-pass", "init-confirm", "unlock"
	initPassphrase []byte
	// initRecovery is the recovery setting the pending init will use. Like
	// addAutoload it is remembered across a multi-step prompt, here the
	// passphrase-and-confirm pair.
	initRecovery bool

	recoveryInput textinput.Model
	showRecovery  bool

	// The prompt for one of a key's details; see vault_meta.go.
	metaInput textinput.Model
	showMeta  bool
	metaField metaField
	metaKey   string

	// recoveryDisplay shows a new vault's recovery phrase, kept in secure
	// memory and freed when the display is dismissed. Drawing it makes
	// strings of it, which nothing can clear: the view is the one place.
	recoveryDisplay struct {
		visible bool
		phrase  []byte
		file    string
	}

	status    string
	statusErr bool
	width     int
	height    int
	focus     int
}

// NewVaultScreen creates a VaultScreen for the given skeleton, config path, socket path,
// and resolved (or unresolved) vault path from config.
func NewVaultScreen(sk *Skeleton, configPath, socketPath, vaultPath string) *VaultScreen {
	prefix := zone.NewPrefix()

	pi := secretinput.New()
	pi.Placeholder = "passphrase"
	pi.EchoChar = '*'

	ri := textinput.New()
	ri.Placeholder = "24-word recovery phrase"

	mi := textinput.New()
	mi.SetWidth(56)

	btns := NewButtonRow()
	btns.ZonePrefix = prefix + "ctrl-"

	innerW := keyBoxInnerWidth(defaultViewWidth)
	rowW := innerW + keyCellPadOverhead
	t := table.New(
		table.WithColumns(vaultTableColumns(innerW)),
		table.WithRows([]table.Row{}),
		table.WithFocused(true),
		table.WithHeight(defaultKeyTableHeight),
		table.WithWidth(rowW),
	)
	t.SetStyles(vaultTableStyles(rowW, sk.Styles(), true))

	return &VaultScreen{
		sk:            sk,
		configPath:    configPath,
		socketPath:    socketPath,
		vaultPath:     vaultPath,
		table:         t,
		buttons:       btns,
		zonePrefix:    prefix,
		fileSelector:  NewFileSelector(ModeLoadFile, "Select key file", sk.Styles()),
		passInput:     pi,
		recoveryInput: ri,
		metaInput:     mi,
		status:        "loading...",
		focus:         vaultFocusTable,
	}
}

func (s *VaultScreen) HasModal() bool {
	return s.fileSelector.Visible() || s.showPass || s.showRecovery || s.showMeta || s.recoveryDisplay.visible
}

func (s *VaultScreen) HasActiveTextInput() bool {
	return s.showPass || s.showRecovery || s.showMeta
}

func (s *VaultScreen) Init() tea.Cmd {
	return listVaultIdentitiesCmd(s.vaultPath, s.socketPath)
}

// Refresh re-lists vault identities. Called by Skeleton whenever the Vault tab becomes
// active, so state changed elsewhere (e.g. an unlock done from the Agent tab, or a vault
// initialized/populated after this screen's Init already ran) is picked up on tab switch.
func (s *VaultScreen) Refresh() tea.Cmd {
	return listVaultIdentitiesCmd(s.vaultPath, s.socketPath)
}

// HandleDKey lets Skeleton's global 'd' key remove the selected identity when the
// identity table is focused, instead of entering daemon focus (see skeleton.go).
func (s *VaultScreen) HandleDKey() (tea.Cmd, bool) {
	if s.focus != vaultFocusTable || s.HasModal() {
		return nil, false
	}
	_, cmd := s.removeSelected()
	return cmd, true
}

func (s *VaultScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if s.fileSelector.Visible() {
		switch msg.(type) {
		case tea.WindowSizeMsg, FileSelectedMsg, FilePickerCancelledMsg, vaultIdentitiesMsg, vaultOpResultMsg, vaultInitResultMsg, ButtonFlashDoneMsg:
			// Handle these below.
		default:
			return s, s.fileSelector.Update(msg)
		}
	}

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.width = msg.Width
		s.height = msg.Height
		s.resizeTable()
		s.fileSelector.SetHeight(max(s.height-fileSelectorHeightReserve, fileSelectorMinHeight))
		return s, nil

	case ThemeChangedMsg:
		s.resizeTable()
		return s, nil

	case FileSelectedMsg:
		s.fileSelector.Hide()
		s.focus = vaultFocusTable
		return s, addVaultKeyCmd(s.socketPath, msg.Path, s.addAutoload)

	case FilePickerCancelledMsg:
		s.fileSelector.Hide()
		s.focus = vaultFocusTable
		return s, nil

	case ButtonFlashDoneMsg:
		s.buttons.ClearPress()
		return s, nil

	case vaultIdentitiesMsg:
		if msg.err != nil {
			s.status = msg.err.Error()
			s.statusErr = true
			s.rows = nil
			s.table.SetRows(nil)
			s.resizeTable()
			if msg.locked {
				// A locked vault is a vault: do not offer to create one.
				s.vaultInitialized = true
			}
			return s, nil
		}
		s.vaultInitialized = msg.initialized
		s.listedPath = msg.vaultPath
		if !msg.initialized {
			s.rows = nil
			s.table.SetRows(nil)
			s.resizeTable()
			s.statusErr = false
			s.status = "vault not initialized - press i to initialize"
			return s, nil
		}
		s.rows = msg.rows
		s.syncTableRows()
		if len(s.rows) > 0 && s.table.Cursor() < 0 {
			s.table.SetCursor(0)
		}
		s.resizeTable()
		s.statusErr = false
		if len(s.rows) == 0 {
			s.status = "no identities in vault"
		} else {
			s.status = fmt.Sprintf("%d identity(ies) in vault", len(s.rows))
		}
		return s, nil

	case vaultOpResultMsg:
		if msg.err != nil {
			s.status = msg.err.Error()
			s.statusErr = true
			return s, nil
		}
		s.status = msg.status
		s.statusErr = false
		return s, listVaultIdentitiesCmd(s.vaultPath, s.socketPath)

	case vaultInitResultMsg:
		if msg.err != nil {
			s.status = msg.err.Error()
			s.statusErr = true
			return s, nil
		}
		s.statusErr = false
		s.vaultInitialized = true
		if len(msg.mnemonic) != 0 {
			securemem.Free(s.recoveryDisplay.phrase)
			s.recoveryDisplay.visible = true
			s.recoveryDisplay.phrase = msg.mnemonic
			s.recoveryDisplay.file = msg.recoveryFile
		}
		s.status = "vault initialized"
		if len(msg.mnemonic) == 0 {
			s.status = "vault initialized without a recovery phrase"
		}
		return s, listVaultIdentitiesCmd(s.vaultPath, s.socketPath)

	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft || s.HasModal() {
			return s, nil
		}
		return s.handleMouse(msg.X, msg.Y)

	case tea.MouseReleaseMsg:
		if msg.Button != tea.MouseLeft || s.HasModal() {
			return s, nil
		}
		return s.handleMouse(msg.X, msg.Y)

	case tea.KeyPressMsg:
		if s.recoveryDisplay.visible {
			s.recoveryDisplay.visible = false
			securemem.Free(s.recoveryDisplay.phrase)
			s.recoveryDisplay.phrase = nil
			return s, nil
		}
		if s.showPass {
			return s.handlePassInput(msg)
		}
		if s.showRecovery {
			return s.handleRecoveryInput(msg)
		}
		if s.showMeta {
			return s.handleMetaInput(msg)
		}
		if s.fileSelector.Visible() {
			return s, s.fileSelector.Update(msg)
		}
		return s.handleKeys(msg)
	}

	if s.focus == vaultFocusTable {
		var cmd tea.Cmd
		s.table, cmd = s.table.Update(msg)
		return s, cmd
	}
	return s, nil
}

func (s *VaultScreen) handleKeys(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "esc":
		return s, tea.Quit

	case "up", "k":
		switch s.focus {
		case vaultFocusTable:
			if s.table.Cursor() > 0 {
				var cmd tea.Cmd
				s.table, cmd = s.table.Update(msg)
				return s, cmd
			}
			return s, navToTabBarCmd()
		case vaultFocusButtons:
			s.focus = vaultFocusTable
			s.buttons.Focused = false
			s.syncTableSelection()
		}
		return s, nil

	case "down", "j":
		if s.focus == vaultFocusTable {
			rows := s.table.Rows()
			cursor := s.table.Cursor()
			if len(rows) > 0 && cursor < len(rows)-1 {
				var cmd tea.Cmd
				s.table, cmd = s.table.Update(msg)
				return s, cmd
			}
			s.focus = vaultFocusButtons
			s.buttons.Focused = true
			s.syncTableSelection()
		}
		return s, nil

	case "left":
		if s.focus == vaultFocusButtons {
			s.buttons.Left()
		}
		return s, nil

	case "right":
		if s.focus == vaultFocusButtons {
			s.buttons.Right()
		}
		return s, nil

	case "enter":
		if s.focus == vaultFocusButtons {
			ids := s.syncButtons()
			if s.buttons.Active < len(ids) {
				return s.pressButton(s.buttons.Active, ids[s.buttons.Active])
			}
		}
		return s, nil

	case "i":
		return s, s.startInit(true)

	case "I":
		return s, s.startInit(false)

	case "a":
		return s, s.startAdd(true)

	case "A":
		return s, s.startAdd(false)

	case "backspace", "delete":
		return s.removeSelected()

	case "o":
		return s.loadSelected()

	case "+":
		return s.setAutoloadSelected(true)

	case "-":
		return s.setAutoloadSelected(false)

	case "T":
		return s, s.startMeta(metaTags)

	case "N":
		return s, s.startMeta(metaNotes)

	case "E":
		return s, s.startMeta(metaExpires)

	case "B":
		return s, s.toggleNotify()

	case "U":
		return s, s.startUnlockPassphrase()

	case "R":
		return s, s.startUnlockRecovery()

	case "l":
		return s, s.startLock()
	}

	if s.focus == vaultFocusTable {
		var cmd tea.Cmd
		s.table, cmd = s.table.Update(msg)
		return s, cmd
	}
	return s, nil
}

func (s *VaultScreen) handlePassInput(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		s.showPass = false
		s.passInput.Blur()
		s.passInput.Reset()
		securemem.Free(s.initPassphrase)
		s.initPassphrase = nil
		return s, nil
	case "enter":
		value := s.passInput.Take()
		switch s.passAction {
		case "init-pass":
			if len(value) == 0 {
				s.status = "passphrase cannot be empty"
				s.statusErr = true
				return s, nil
			}
			s.initPassphrase = value
			s.passAction = "init-confirm"
			s.passInput.Placeholder = "confirm passphrase"
			return s, nil
		case "init-confirm":
			match := string(value) == string(s.initPassphrase)
			securemem.Free(value)
			if !match {
				s.status = "passphrases do not match"
				s.statusErr = true
				s.passAction = "init-pass"
				s.passInput.Placeholder = "new vault passphrase"
				securemem.Free(s.initPassphrase)
				s.initPassphrase = nil
				return s, nil
			}
			s.showPass = false
			s.passInput.Blur()
			passphrase := s.initPassphrase
			s.initPassphrase = nil
			s.status = "initializing..."
			s.statusErr = false
			return s, initVaultCmd(s.vaultPath, passphrase, s.initRecovery)
		case "unlock":
			s.showPass = false
			s.passInput.Blur()
			s.status = "unlocking..."
			s.statusErr = false
			return s, unlockVaultPassphraseCmd(s.socketPath, value)
		}
		securemem.Free(value)
		return s, nil
	}
	var cmd tea.Cmd
	s.passInput, cmd = s.passInput.Update(msg)
	return s, cmd
}

func (s *VaultScreen) handleRecoveryInput(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		s.showRecovery = false
		s.recoveryInput.Blur()
		return s, nil
	case "enter":
		mnemonic := []byte(s.recoveryInput.Value()) // its whitespace is the vault's to collapse
		s.recoveryInput.SetValue("")
		s.showRecovery = false
		s.recoveryInput.Blur()
		s.status = "unlocking..."
		s.statusErr = false
		return s, unlockVaultRecoveryCmd(s.socketPath, mnemonic)
	}
	var cmd tea.Cmd
	s.recoveryInput, cmd = s.recoveryInput.Update(msg)
	return s, cmd
}

func (s *VaultScreen) handleMouse(x, y int) (tea.Model, tea.Cmd) {
	rows := s.table.Rows()
	for i := range rows {
		if inZoneBounds(fmt.Sprintf("%skey-%d", s.zonePrefix, i), x, y) {
			s.focus = vaultFocusTable
			s.buttons.Focused = false
			s.table.SetCursor(i)
			s.syncTableSelection()
			return s, nil
		}
	}
	ids := s.syncButtons()
	if btn := s.buttons.HandleMouse(x, y); btn >= 0 {
		return s.pressButton(btn, ids[btn])
	}
	return s, nil
}

// vaultButtonDesc is one entry in the button row: its stable action id, current
// label, and whether it should render disabled given current vault/lock state.
type vaultButtonDesc struct {
	id       int
	label    string
	disabled bool
}

// visibleButtons returns the button row contents for the current state: Init only
// appears before the vault is initialized; Unlock/Recovery grey out once the vault
// is known to be unlocked, and Lock greys out once it's known to be locked.
func (s *VaultScreen) visibleButtons() []vaultButtonDesc {
	var out []vaultButtonDesc
	if !s.vaultInitialized {
		out = append(out, vaultButtonDesc{vBtnInit, "[i]nit", false})
	}
	unlockDisabled := s.sk.vaultKnown && !s.sk.vaultLocked
	lockDisabled := s.sk.vaultKnown && s.sk.vaultLocked
	out = append(out,
		vaultButtonDesc{vBtnAdd, "[a]dd", false},
		vaultButtonDesc{vBtnRemove, "[d]elete", false},
		vaultButtonDesc{vBtnLoad, "[o]load", false},
		vaultButtonDesc{vBtnAutoloadOn, "[+]auto", false},
		vaultButtonDesc{vBtnAutoloadOff, "[-]auto", false},
		vaultButtonDesc{vBtnUnlock, "[U]nlock", unlockDisabled},
		vaultButtonDesc{vBtnRecovery, "[R]ecovery", unlockDisabled},
		vaultButtonDesc{vBtnLock, "[l]ock", lockDisabled},
	)
	return out
}

// syncButtons rebuilds s.buttons.Labels/Disabled from current state and returns the
// parallel slice mapping each visible button's row position to its stable action id.
func (s *VaultScreen) syncButtons() []int {
	descs := s.visibleButtons()
	labels := make([]string, len(descs))
	ids := make([]int, len(descs))
	disabled := make(map[int]bool, len(descs))
	for i, d := range descs {
		labels[i] = d.label
		ids[i] = d.id
		if d.disabled {
			disabled[i] = true
		}
	}
	s.buttons.Labels = labels
	s.buttons.Disabled = disabled
	if s.buttons.Active >= len(labels) {
		s.buttons.Active = len(labels) - 1
	}
	if s.buttons.Active < 0 {
		s.buttons.Active = 0
	}
	return ids
}

func (s *VaultScreen) pressButton(row, id int) (tea.Model, tea.Cmd) {
	s.buttons.Active = row
	if s.buttons.Disabled[row] {
		return s, nil
	}
	s.buttons.Press()
	var action tea.Cmd
	switch id {
	case vBtnInit:
		action = s.startInit(true)
	case vBtnAdd:
		action = s.startAdd(true)
	case vBtnRemove:
		_, action = s.removeSelected()
	case vBtnLoad:
		_, action = s.loadSelected()
	case vBtnAutoloadOn:
		_, action = s.setAutoloadSelected(true)
	case vBtnAutoloadOff:
		_, action = s.setAutoloadSelected(false)
	case vBtnUnlock:
		action = s.startUnlockPassphrase()
	case vBtnRecovery:
		action = s.startUnlockRecovery()
	case vBtnLock:
		action = s.startLock()
	}
	return s, tea.Batch(action, ButtonFlashCmd())
}

// startAdd opens the file picker for an add. autoload matches the CLI's
// --no-autoload: off stores the key for this agent's lifetime only, so it is
// gone again after the daemon restarts.
func (s *VaultScreen) startAdd(autoload bool) tea.Cmd {
	s.addAutoload = autoload
	s.focus = vaultFocusTable
	return s.fileSelector.Show()
}

// startInit opens the passphrase prompt for a new vault. withRecovery matches
// the CLI's --no-recovery inverted: off means no phrase is generated, and the
// passphrase becomes the only way in — losing it loses the vault.
func (s *VaultScreen) startInit(withRecovery bool) tea.Cmd {
	s.showPass = true
	s.passAction = "init-pass"
	securemem.Free(s.initPassphrase)
	s.initPassphrase = nil
	s.initRecovery = withRecovery
	s.passInput.Reset()
	s.passInput.Placeholder = "new vault passphrase"
	if !withRecovery {
		s.passInput.Placeholder = "new vault passphrase (no recovery phrase)"
	}
	return s.passInput.Focus()
}

// startUnlockPassphrase opens the unlock-passphrase prompt, unless the shared vault
// lock state already says the vault is unlocked (mirrors the Unlock button's grey-out).
func (s *VaultScreen) startUnlockPassphrase() tea.Cmd {
	if s.sk.vaultKnown && !s.sk.vaultLocked {
		s.status = "vault already unlocked"
		s.statusErr = false
		return nil
	}
	s.showPass = true
	s.passAction = "unlock"
	s.passInput.Reset()
	s.passInput.Placeholder = "unlock passphrase"
	return s.passInput.Focus()
}

// startUnlockRecovery opens the recovery-phrase prompt, unless the vault is already
// known to be unlocked.
func (s *VaultScreen) startUnlockRecovery() tea.Cmd {
	if s.sk.vaultKnown && !s.sk.vaultLocked {
		s.status = "vault already unlocked"
		s.statusErr = false
		return nil
	}
	s.showRecovery = true
	s.recoveryInput.SetValue("")
	return s.recoveryInput.Focus()
}

// startLock locks the vault agent, unless it's already known to be locked.
func (s *VaultScreen) startLock() tea.Cmd {
	if s.sk.vaultKnown && s.sk.vaultLocked {
		s.status = "vault already locked"
		s.statusErr = false
		return nil
	}
	s.status = "locking..."
	s.statusErr = false
	return vaultLockCmd(s.socketPath)
}

func (s *VaultScreen) selectedFingerprint() string {
	row := s.table.SelectedRow()
	if len(row) == 0 {
		return ""
	}
	return row[0]
}

func (s *VaultScreen) removeSelected() (tea.Model, tea.Cmd) {
	fp := s.selectedFingerprint()
	if fp == "" {
		return s, nil
	}
	return s, removeVaultIdentityCmd(s.socketPath, s.vaultPath, fp)
}

func (s *VaultScreen) loadSelected() (tea.Model, tea.Cmd) {
	fp := s.selectedFingerprint()
	if fp == "" {
		return s, nil
	}
	return s, sessionLoadVaultCmd(s.socketPath, fp)
}

func (s *VaultScreen) setAutoloadSelected(on bool) (tea.Model, tea.Cmd) {
	fp := s.selectedFingerprint()
	if fp == "" {
		return s, nil
	}
	return s, setVaultAutoloadCmd(s.socketPath, fp, on)
}

func (s *VaultScreen) resizeTable() {
	w := s.width
	if w < 1 {
		w = defaultViewWidth
	}
	innerW := keyBoxInnerWidth(w)
	rowW := innerW + keyCellPadOverhead
	s.table.SetColumns(vaultTableColumns(innerW))
	// The columns a width affords decide how many cells a row carries, so the
	// rows are rebuilt whenever they change.
	s.syncTableRows()
	s.table.SetWidth(rowW)
	s.table.SetHeight(s.tableHeight())
	s.syncTableSelection()
}

// syncTableRows renders the identity rows to the table's current columns.
// bubbles' table indexes its columns by cell position while rendering a row, so
// a row must never carry more cells than there are columns — which is what lets
// the key file column disappear on a narrow terminal.
func (s *VaultScreen) syncTableRows() {
	cols := len(s.table.Columns())
	rows := make([]table.Row, len(s.rows))
	for i, r := range s.rows {
		autoload := "off"
		if r.autoload {
			autoload = "on"
		}
		cells := table.Row{r.fingerprint, r.loaded, autoload, r.comment, r.keyType, r.keyFile}
		if cols > 0 && len(cells) > cols {
			cells = cells[:cols]
		}
		rows[i] = cells
	}
	s.table.SetRows(rows)
}

// syncTableSelection keeps row data visible and toggles the cursor-row highlight only
// while the identity table is the active focus target (mirrors AgentScreen).
func (s *VaultScreen) syncTableSelection() {
	rows := s.table.Rows()
	if len(rows) > 0 && s.table.Cursor() < 0 {
		s.table.SetCursor(0)
	}
	highlighted := s.sk.ScreenActive() && s.focus == vaultFocusTable && len(rows) > 0
	s.table.SetStyles(vaultTableStyles(s.table.Width(), s.sk.Styles(), highlighted))
}

func (s *VaultScreen) tableHeight() int {
	rowCount := len(s.table.Rows())
	if rowCount == 0 {
		return minTableHeight
	}
	h := rowCount + 2
	if h > agentLoadedKeysMaxRows {
		h = agentLoadedKeysMaxRows
	}
	if h < minTableHeight {
		h = minTableHeight
	}
	return h
}

// renderTable renders the identity table with the same per-row cell-background
// highlight AgentScreen's KeyTable uses (via renderVaultTableRow/vaultTableStyles),
// rather than bubbles/table's own cursor rendering, so focus styling matches exactly.
func (s *VaultScreen) renderTable(st Styles, highlightCursor bool) string {
	styles := vaultTableStyles(s.table.Width(), st, highlightCursor)
	cols := s.table.Columns()
	rows := s.table.Rows()
	cursor := s.table.Cursor()

	out := s.tableHeaderLines()
	for r, row := range rows {
		selected := highlightCursor && r == cursor
		line := renderVaultTableRow(row, cols, styles, selected)
		line = zone.Mark(fmt.Sprintf("%skey-%d", s.zonePrefix, r), line)
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// tableHeaderLines reuses bubbles/table's own header rendering (header text + rule)
// so only the data rows below are rendered manually.
func (s *VaultScreen) tableHeaderLines() []string {
	lines := strings.Split(s.table.View(), "\n")
	if len(lines) >= 2 {
		return lines[:2]
	}
	return lines
}

func renderVaultTableRow(row table.Row, cols []table.Column, styles table.Styles, selected bool) string {
	var parts []string
	for i, value := range row {
		if i >= len(cols) || cols[i].Width <= 0 {
			continue
		}
		w := cols[i].Width
		box := lipgloss.NewStyle().Width(w).MaxWidth(w).Inline(true)
		cut := ansi.Truncate(value, w, "…")
		if cols[i].Title == vaultKeyFileColumn {
			// A path that does not fit loses its leading directories, not its
			// file name: "…/work/id_ed25519" says more than "~/Documents/pro…".
			cut = value
			if over := ansi.StringWidth(value) - w; over > 0 {
				cut = ansi.TruncateLeft(value, over+1, "…")
			}
		}
		text := box.Render(cut)
		if selected {
			parts = append(parts, styles.Selected.Render(text))
		} else {
			parts = append(parts, styles.Cell.Render(text))
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, parts...)
}

func (s *VaultScreen) View() tea.View {
	width := s.width
	height := s.height
	if width < 1 {
		width = defaultViewWidth
	}
	if height < 1 {
		height = defaultViewHeight
	}
	active := s.sk.ScreenActive()
	st := s.sk.Styles()

	if s.fileSelector.Visible() {
		innerW := width - 2
		if innerW < 1 {
			innerW = 1
		}
		return tea.NewView(lipgloss.Place(innerW, height, lipgloss.Center, lipgloss.Center,
			s.fileSelector.View(width, height, active, st)))
	}

	if s.showPass {
		title := "Enter passphrase"
		switch s.passAction {
		case "init-pass":
			title = "Set new vault passphrase"
		case "init-confirm":
			title = "Confirm vault passphrase"
		case "unlock":
			title = "Enter unlock passphrase"
		}
		rendered := st.SectionTitleStyle.Render(title)
		return tea.NewView(lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center,
			rendered+"\n"+st.FocusedBorderStyle.Render(s.passInput.View())))
	}

	if s.showRecovery {
		title := st.SectionTitleStyle.Render("Enter 24-word recovery phrase")
		return tea.NewView(lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center,
			title+"\n"+st.FocusedBorderStyle.Render(s.recoveryInput.View())))
	}

	if s.showMeta {
		return s.metaView(width, height, st)
	}

	if s.recoveryDisplay.visible {
		title := st.SectionTitleStyle.Render("Vault initialized — recovery phrase (write these down)")
		boxW := sectionBoxWidth(width) - 4
		body := lipgloss.NewStyle().Width(boxW).Render(string(s.recoveryDisplay.phrase))
		box := st.FocusedBorderStyle.Width(boxW).Render(body)
		hint := st.DimStyle.Render("Also written to " + utils.DisplayPath(s.recoveryDisplay.file) + " (readable only by you). Press any key to continue.")
		return tea.NewView(lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center,
			title+"\n"+box+"\n"+hint))
	}

	title := st.SectionTitleStyle.Render(" Vault Identities")
	border := st.UnfocusedBorderStyle
	if s.sk.vaultKnown && s.sk.vaultLocked {
		border = st.WarnBorderStyle
	} else if active && s.focus == vaultFocusTable {
		border = st.FocusedBorderStyle
	}
	tableHighlighted := active && s.focus == vaultFocusTable && len(s.table.Rows()) > 0
	tableBox := border.Render(s.renderTable(st, tableHighlighted))

	s.syncButtons()
	buttonsLine := s.buttons.View(st)
	pathLine := st.DimStyle.Render("vault: " + s.vaultPathLabel())

	content := lipgloss.Place(width, 0, lipgloss.Center, lipgloss.Top,
		title+"\n"+tableBox+"\n\n"+buttonsLine+"\n"+pathLine+"\n"+st.DimStyle.Render(s.metaLine(width)))
	contentLines := strings.Count(content, "\n") + 1
	if padTop := (height - contentLines) / 2; padTop > 0 {
		content = strings.Repeat("\n", padTop) + content
	}
	return tea.NewView(content)
}

// vaultPathLabel names the vault under the table: the file the last listing came
// from, else the configured one, else nothing more than who holds it.
func (s *VaultScreen) vaultPathLabel() string {
	switch {
	case s.listedPath != "":
		return utils.DisplayPath(s.listedPath)
	case s.vaultPath != "":
		return utils.DisplayPath(s.vaultPath)
	default:
		return "held by the agent"
	}
}

func (s *VaultScreen) StatusTextRaw() (string, bool) {
	return s.status, s.statusErr
}

func (s *VaultScreen) HelpEntries() []string {
	st := s.sk.Styles()
	return []string{
		st.HelpRow("Vault controls", ""),
		st.HelpRow("i", "Init vault (until initialized)"),
		st.HelpRow("I", "Init vault without a recovery phrase"),
		st.HelpRow("a", "Add key"),
		st.HelpRow("A", "Add key without autoload (session only)"),
		st.HelpRow("d / bksp", "Remove identity"),
		st.HelpRow("o", "Session-load identity"),
		st.HelpRow("+ / -", "Autoload on / off"),
		st.HelpRow("T / N / E", "Tags / notes / expiry reminder"),
		st.HelpRow("B", "Notify when the key is used, on or off"),
		st.HelpRow("U", "Unlock (passphrase)"),
		st.HelpRow("R", "Unlock (recovery phrase)"),
		st.HelpRow("l", "Lock vault"),
		st.HelpRow("down at last row", "Move to buttons; up returns to table"),
		"",
	}
}

// vaultKeyFileColumn titles the column holding the path a key was added from.
// renderVaultTableRow keys off it to elide from the left, since the file name
// is the useful half of a path.
const vaultKeyFileColumn = "Key file"

const (
	vaultTableCommentMinW = 12
	// 14 columns is the narrowest that still says something: an elided path
	// renders as "…/id_ed25519", which is the half worth keeping.
	vaultTableKeyFileMinW = 14
	vaultTableKeyFileMaxW = 40
)

// vaultTableColumns lays out the vault identity columns within width w. The key
// file column is present only when there is room for it.
func vaultTableColumns(w int) []table.Column {
	if w < keyTableMinTotalWidth {
		w = keyTableMinTotalWidth
	}
	fpW := 44
	loadedW := 8
	autoloadW := 10
	typeW := 12
	rest := w - fpW - loadedW - autoloadW - typeW

	// The comment and the key file share whatever the fixed columns leave. The
	// key file is the column worth dropping when the terminal is narrow: the
	// comment is what people scan by, and the path is recoverable from the CLI.
	commentW := rest
	keyFileW := 0
	if rest >= vaultTableCommentMinW+vaultTableKeyFileMinW {
		keyFileW = rest / 2
		if keyFileW < vaultTableKeyFileMinW {
			keyFileW = vaultTableKeyFileMinW
		}
		if keyFileW > vaultTableKeyFileMaxW {
			keyFileW = vaultTableKeyFileMaxW
		}
		commentW = rest - keyFileW
	}
	if commentW < vaultTableCommentMinW {
		commentW = vaultTableCommentMinW
	}

	cols := []table.Column{
		{Title: "Fingerprint", Width: fpW},
		{Title: "Loaded", Width: loadedW},
		{Title: "Autoload", Width: autoloadW},
		{Title: "Comment", Width: commentW},
		{Title: "Type", Width: typeW},
	}
	if keyFileW > 0 {
		cols = append(cols, table.Column{Title: vaultKeyFileColumn, Width: keyFileW})
	}
	return cols
}

// vaultTableStyles reuses keyTableStyles so the vault table matches the agent key
// table's colors and selection styling exactly.
func vaultTableStyles(rowWidth int, st Styles, highlightCursor bool) table.Styles {
	styles := keyTableStyles(rowWidth, st)
	if !highlightCursor {
		styles.Selected = lipgloss.NewStyle().
			Foreground(lipgloss.Color(st.TableCellFgHex)).
			Padding(0, 1)
	}
	return styles
}

// Commands
//
// Every command here is a tea.Cmd wrapper over internal/vaultops: the vault
// work itself is shared with the CLI, and what is left is turning a typed
// result into the screen's own message vocabulary. The Env these build never
// sets AskPassphrase, because a tea.Cmd cannot block for input — the screen's
// passphrase modal does that, and drives unlockVaultPassphraseCmd itself.

// vaultEnv is the environment a vault command runs in. vaultPath is empty for
// the commands that only need the agent, which then resolve a selected row by
// its fingerprint alone, and for a screen whose vault only the agent can find.
func vaultEnv(vaultPath, socketPath string) vaultops.Env {
	return vaultops.Env{VaultPath: vaultPath, SocketPath: socketPath}
}

// vaultStatusErr flattens a vaultops failure into the one sentence the status
// line shows, keeping the remedy the CLI prints on a second line rather than
// dropping it.
func vaultStatusErr(err error) error {
	if hint := vaultops.HintOf(err); hint != "" {
		return fmt.Errorf("%s — %s", err.Error(), hint)
	}
	return err
}

func listVaultIdentitiesCmd(vaultPath, socketPath string) tea.Cmd {
	return func() tea.Msg {
		res, err := vaultops.List(vaultEnv(vaultPath, socketPath))
		if err != nil {
			if vaultops.CodeOf(err) == vaultops.CodeVaultLocked {
				// The CLI's remedy names commands; here the unlock is a key away.
				return vaultIdentitiesMsg{locked: true, err: errors.New("vault locked - press U to unlock")}
			}
			return vaultIdentitiesMsg{err: vaultStatusErr(err)}
		}
		if !res.Initialized {
			return vaultIdentitiesMsg{initialized: false, vaultPath: res.VaultPath}
		}
		rows := make([]vaultIdentityRow, len(res.Identities))
		for i, id := range res.Identities {
			keyFile := "-"
			if id.Filepath != "" {
				keyFile = utils.DisplayPath(id.Filepath)
			}
			rows[i] = vaultIdentityRow{
				fingerprint: id.Fingerprint,
				loaded:      id.Loaded.String(),
				autoload:    id.Autoload,
				comment:     id.Comment,
				keyType:     id.KeyType,
				keyFile:     keyFile,
				meta:        id.Meta,
			}
		}
		return vaultIdentitiesMsg{rows: rows, initialized: true, vaultPath: res.VaultPath}
	}
}

func initVaultCmd(vaultPath string, passphrase []byte, withRecovery bool) tea.Cmd {
	return func() tea.Msg {
		defer securemem.Free(passphrase)
		res, err := vaultops.Init(vaultEnv(vaultPath, ""), passphrase, vaultops.InitOptions{Recovery: withRecovery})
		if err != nil {
			return vaultInitResultMsg{err: vaultStatusErr(err)}
		}
		return vaultInitResultMsg{mnemonic: res.Mnemonic, recoveryFile: res.RecoveryFile}
	}
}

func addVaultKeyCmd(socketPath, path string, autoload bool) tea.Cmd {
	return func() tea.Msg {
		if _, err := vaultops.Add(vaultEnv("", socketPath), []string{path}, autoload); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "key added: " + utils.DisplayPath(path)}
	}
}

func removeVaultIdentityCmd(socketPath, vaultPath, fingerprint string) tea.Cmd {
	return func() tea.Msg {
		if _, err := vaultops.Remove(vaultEnv(vaultPath, socketPath), []string{fingerprint}); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "identity removed"}
	}
}

func sessionLoadVaultCmd(socketPath, fingerprint string) tea.Cmd {
	return func() tea.Msg {
		if _, err := vaultops.SessionLoad(vaultEnv("", socketPath), []string{fingerprint}); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "loaded into agent session"}
	}
}

func setVaultAutoloadCmd(socketPath, fingerprint string, on bool) tea.Cmd {
	return func() tea.Msg {
		if _, err := vaultops.SetAutoload(vaultEnv("", socketPath), []string{fingerprint}, on); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		state := "off"
		if on {
			state = "on"
		}
		return vaultOpResultMsg{status: "autoload " + state}
	}
}

func unlockVaultPassphraseCmd(socketPath string, passphrase []byte) tea.Cmd {
	return func() tea.Msg {
		defer securemem.Free(passphrase)
		if err := vaultops.UnlockPassphrase(vaultEnv("", socketPath), passphrase); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "vault unlocked"}
	}
}

func unlockVaultRecoveryCmd(socketPath string, mnemonic []byte) tea.Cmd {
	return func() tea.Msg {
		defer clear(mnemonic)
		if err := vaultops.UnlockRecovery(vaultEnv("", socketPath), mnemonic); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "vault unlocked with recovery phrase"}
	}
}

// vaultLockCmd locks the vault agent immediately; no passphrase needed since
// locking just wipes the in-memory master key (mirrors lockVaultCmd in
// agent.go, which serves keys-mode agents too and so cannot share this path).
func vaultLockCmd(socketPath string) tea.Cmd {
	return func() tea.Msg {
		if err := vaultops.Lock(vaultEnv("", socketPath)); err != nil {
			return vaultOpResultMsg{err: vaultStatusErr(err)}
		}
		return vaultOpResultMsg{status: "vault locked"}
	}
}
