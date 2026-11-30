package tray

// The main window lays itself out in code, not from its template, so it can
// be resized: the template only creates the controls. mainLayout places
// every control for a client area and the controls' natural widths, and is
// plain arithmetic, so it is tested on every OS.
//
// Under a header naming the agent, with the button that starts or stops it,
// a tab strip switches the body between five pages. The Keys page follows
// the list/details pattern: a command bar for what is not about one key, the
// keys on the left, and on the right everything about the one selected, with
// what can be done to it. The Vault page is laid out the same way: what the
// vault is on the left, and on the right what can be done to it, as settings
// cards in groups, after Windows' own Settings: a title and a line of
// explanation, and the control at the right, every card's button the same
// width. The Activity page is a list across the window.
// The Settings page edits config in cards too. Controls are greyed,
// not hidden, when they cannot be used, so nothing moves as the state
// changes. Below every page, a status line and a footer. Every page is always
// placed; the window shows one.

// box is a control's rectangle in client pixels.
type box struct{ x, y, w, h int }

// layoutMetrics is what mainLayout needs to know beyond the client size.
type layoutMetrics struct {
	dpi int
	// natural is the width each button or label needs for its content, in
	// pixels at dpi. A control missing from it keeps a fixed width.
	natural map[uint16]int
	// pubLines is how many lines the public key wraps to at the details
	// pane's width; 0 when nothing is selected.
	pubLines int
	// certLines is how many lines describe the key's certificate.
	certLines int
	// hidden holds the buttons not shown now, which give up their place in
	// a row to the next.
	hidden map[uint16]bool
}

// Sizes at 96 DPI, after Windows' own: 32-pixel buttons, 16-pixel margins.
const (
	lyMargin      = 16
	lyGap         = 8
	lyButtonH     = 32
	lyFieldH      = 26
	lyLabelH      = 18
	lyStateIcon   = 32
	lyTitleH      = 28
	lyDetailH     = 24
	lyListMinW    = 280
	lyListMaxW    = 460
	lyDetailMinW  = 340
	lyLineH       = 18 // one line of the public key
	lyPubMinLine  = 2
	lyPubMaxLine  = 6
	lyCertMaxLine = 8
	lyProfileW    = 150
	lyComboW      = 132
	lyBodyMinH    = 464
	lyPathListH   = 160 // the tallest of the Settings page's lists
	lyRowH        = 24  // one of the Vault page's facts
	lyRowLabelW   = 120
	lyHeaderH     = 20  // a section's header on a card page
	lyCardH       = 38  // a card: a title over a secondary line
	lyCardBtnW    = 120 // the narrowest card button, after Fluent's
	lySectionGap  = 12
	lyNotesLines  = 3  // the fewest lines of notes
	lyCheckRowH   = 24 // a check box on its own
	lyCheckH      = 20 // a check box with a caption line under it, on the Settings page
)

// vaultCardButtons are the Vault page's card buttons, which share one width.
var vaultCardButtons = []uint16{idVaultPasswd, idVaultRecovery, idVaultBackup, idVaultImport, idVaultAsk}

// autoLockControls are the Vault page's Auto-lock settings.
var autoLockControls = []uint16{idAutoLockTitle, idAutoLockCaption, idAutoLockSession, idAutoLockSleep, idAutoLockIdleLabel, idAutoLockIdle}

// helloControls are the Vault page's quick unlock settings.
var helloControls = []uint16{idVaultHello, idVaultSignIn, idVaultHelloCaption}

// vaultPage holds every control on the Vault page.
var vaultPage = func() map[uint16]bool {
	m := map[uint16]bool{idVaultTitle: true, idVaultSub: true, idMainCreateVault: true, idVaultOpenFolder: true, idVaultCopyPath: true,
		idVaultAskTitle: true, idVaultAskCaption: true, idVaultAsk: true}
	for _, id := range helloControls {
		m[id] = true
	}
	for _, id := range autoLockControls {
		m[id] = true
	}
	for _, id := range vaultCardButtons {
		m[id] = true
	}
	for id := uint16(idVaultSecHeader); id <= idVaultFileCaption; id++ {
		m[id] = true
	}
	for i := range vaultRowCount {
		m[vaultRowLabel(i)], m[vaultRowValue(i)] = true, true
	}
	return m
}()

// settingsPage holds every control on the Settings page: its own, and the
// tray's theme and start-up settings.
var settingsPage = func() map[uint16]bool {
	m := map[uint16]bool{idMainThemeLabel: true, idMainTheme: true, idMainStartup: true, idSetWizard: true, idSetWSL: true, idSetMore: true}
	for id := uint16(idSetAgentHeader); id <= idSetDiscard; id++ {
		m[id] = true
	}
	for _, id := range logControls {
		m[id] = true
	}
	return m
}()

// sectionHeaders head the groups of cards, in the section font.
var sectionHeaders = []uint16{idVaultSecHeader, idAutoLockTitle, idVaultFileHeader,
	idSetAgentHeader, idSetVaultHeader, idSetTrayHeader, idSetKeysHeader, idSetDirsHeader, idLogHeader}

// secondaryLabels are drawn in the secondary text colour: the cards'
// explanations.
var secondaryLabels = map[uint16]bool{
	idVaultPasswdCaption: true, idVaultRecoveryCaption: true, idVaultFileCaption: true,
	idVaultHelloCaption: true, idVaultAskCaption: true, idAutoLockCaption: true, idSetTypeCaption: true, idSetSocketCaption: true, idSetVaultCaption: true,
	idSetKeysCaption: true, idSetDirsCaption: true, idSetPageantCaption: true,
	idKeyAskCaption: true, idSetCygwinCaption: true, idSetCardsCaption: true, idHostsCaption: true,
}

// detailButtons are the selected key's actions, in reading order. Remove is
// apart from the rest, at the far end, so it is not pressed for its neighbour.
var detailButtons = []uint16{idKeyCopy, idMainLoad, idMainRename, idKeyShare, idKeyMore}

// scale converts px at 96 DPI to dpi, rounding to the nearest pixel.
func scale(px, dpi int) int { return (px*dpi + 48) / 96 }

// mainMinSize is the smallest client area mainLayout fits everything in.
func mainMinSize(m layoutMetrics) (w, h int) {
	s := func(v int) int { return scale(v, m.dpi) }
	w = s(lyMargin)*2 + s(lyListMinW) + s(lyMargin) + s(lyDetailMinW)
	h = s(lyMargin) + s(lyTitleH+lyLabelH) + s(lyGap) + s(lyButtonH) + s(lyGap) + s(lyButtonH) + s(lyGap) +
		s(lyBodyMinH) + s(lyGap) + s(lyLabelH) + s(lyGap) + s(lyButtonH) + s(lyMargin)
	return w, h
}

// mainLayout places every control of the main window in a cw by ch client area.
func mainLayout(cw, ch int, m layoutMetrics) map[uint16]box {
	s := func(v int) int { return scale(v, m.dpi) }
	nat := func(id uint16, fallback int) int {
		if w, ok := m.natural[id]; ok {
			return w
		}
		return s(fallback)
	}
	out := map[uint16]box{}
	margin, gap, btnH := s(lyMargin), s(lyGap), s(lyButtonH)
	right := cw - margin

	// Header: the state icon, the agent's name and where its keys are, and
	// at the right the button that starts or stops it.
	out[idMainStateIcon] = box{margin, margin + s(2), s(lyStateIcon), s(lyStateIcon)}
	x := right
	// Right to left: what is done to the agent, then to its vault.
	for _, id := range []uint16{idMainAgentToggle, idMainRestart, idMainLock} {
		if m.hidden[id] {
			continue
		}
		w := nat(id, 100)
		x -= w
		out[id] = box{x, margin + s(4), w, btnH}
		x -= gap
	}
	if !m.hidden[idMainProfile] {
		w := s(lyProfileW)
		x -= w
		// As high as its list when open.
		out[idMainProfileLabel] = box{x, margin, 1, 1}
		out[idMainProfile] = box{x, margin + s(4) + (btnH-s(lyFieldH))/2, w, s(200)}
		x -= gap
	}
	textX := margin + s(lyStateIcon) + s(12)
	out[idMainAgent] = box{textX, margin - s(2), max(x-textX, 0), s(lyTitleH)}
	out[idMainSource] = box{textX, margin + s(lyTitleH) - s(2), max(x-textX, 0), s(lyLabelH)}

	// The page tabs, side by side, the same width.
	tabY := margin + s(lyTitleH+lyLabelH) + gap
	tw := max(nat(idMainTabKeys, 90), nat(idMainTabVault, 90), nat(idMainTabSettings, 90), nat(idMainTabActivity, 90), nat(idMainTabHosts, 90))
	out[idMainTabKeys] = box{margin, tabY, tw, btnH}
	out[idMainTabVault] = box{margin + tw, tabY, tw, btnH}
	out[idMainTabActivity] = box{margin + 2*tw, tabY, tw, btnH}
	out[idMainTabHosts] = box{margin + 3*tw, tabY, tw, btnH}
	out[idMainTabSettings] = box{margin + 4*tw, tabY, tw, btnH}
	out[idMainTabLine] = box{margin, tabY + btnH, right - margin, max(s(1), 1)}

	// Command bar: what is not about one key.
	barY := tabY + btnH + gap
	x = margin
	for _, id := range []uint16{idMainAdd, idMainCreateKey, idMainAudit} {
		if m.hidden[id] {
			continue
		}
		w := nat(id, 90)
		out[id] = box{x, barY, w, btnH}
		x += w + gap
	}
	w := nat(idMainRefresh, 90)
	out[idMainRefresh] = box{right - w, barY, w, btnH}

	// Footer and the status line above it.
	footY := ch - margin - btnH
	statusY := footY - gap - s(lyLabelH)
	out[idMainSelftest] = box{margin, footY, nat(idMainSelftest, 110), btnH}
	doctorX := margin + out[idMainSelftest].w + gap
	out[idMainDoctor] = box{doctorX, footY, nat(idMainDoctor, 100), btnH}
	panelX := doctorX + out[idMainDoctor].w + gap
	out[idMainLogPanel] = box{panelX, footY, nat(idMainLogPanel, 110), btnH}
	// The version is the least of the footer: it shortens, then goes.
	infoX := panelX + out[idMainLogPanel].w + gap
	out[idMainInfo] = box{infoX, footY, nat(idMainInfo, 76), btnH}
	afterSelftest := infoX + out[idMainInfo].w + s(lyMargin)
	vw := max(min(nat(idMainVersion, 80), right-afterSelftest), 0)
	out[idMainVersion] = box{right - vw, footY + (btnH-s(lyLabelH))/2, vw, s(lyLabelH)}
	out[idMainStatus] = box{margin, statusY, right - margin, s(lyLabelH)}

	// Body: the list, and beside it the details pane.
	bodyY := barY + btnH + gap
	bodyH := max(statusY-gap-bodyY, 0)
	inner := right - margin
	listW := splitWidth(inner, m.dpi)
	listY := bodyY
	if !m.hidden[idMainFilter] {
		flw := nat(idMainFilterLabel, 40)
		out[idMainFilterLabel] = box{margin, bodyY + (s(lyFieldH)-s(lyLabelH))/2, flw, s(lyLabelH)}
		out[idMainFilter] = box{margin + flw + gap, bodyY, max(listW-flw-gap, 0), s(lyFieldH)}
		listY += s(lyFieldH) + gap
	}
	out[idMainList] = box{margin, listY, listW, max(bodyY+bodyH-listY, 0)}

	dx := margin + listW + s(lyMargin)
	dw := max(right-dx, 0)
	y := bodyY
	out[idMainDetailTitle] = box{dx, y, dw, s(lyDetailH)}
	y += s(lyDetailH)
	out[idMainDetailSub] = box{dx, y, dw, s(lyLabelH)}
	y += s(lyLabelH) + gap

	// The key's actions flow along a row, wrapping when the pane is narrow;
	// Remove ends the last row, at the right.
	x = dx
	for _, id := range detailButtons {
		if m.hidden[id] {
			continue
		}
		w := nat(id, 90)
		if x > dx && x+w > dx+dw {
			x, y = dx, y+btnH+gap
		}
		out[id] = box{x, y, w, btnH}
		x += w + gap
	}
	rw := nat(idMainRemove, 90)
	if x+rw > dx+dw {
		y += btnH + gap
	}
	out[idMainRemove] = box{dx + dw - rw, y, rw, btnH}
	y += btnH + gap

	tw = max(nat(idKeyTabDetails, 90), nat(idKeyTabData, 90))
	out[idKeyTabDetails] = box{dx, y, tw, btnH}
	out[idKeyTabData] = box{dx + tw, y, tw, btnH}
	y += btnH + gap
	pane := box{dx, y, dw, max(bodyY+bodyH-y, 0)}
	keyDetailsLayout(out, pane, m, nat)
	keyDataLayout(out, pane, m, nat)

	page := box{margin, barY, inner, max(statusY-gap-barY, 0)}
	vaultLayout(out, page, m)
	activityLayout(out, page, m)
	hostsLayout(out, page, m)
	settingsLayout(out, page, m)
	return out
}

// keyDetailsLayout places the Details view in pane: what acts at once, then
// the fields that Save saves. The notes have what height is left.
func keyDetailsLayout(out map[uint16]box, pane box, m layoutMetrics, nat func(uint16, int) int) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, y := s(lyGap), pane.y
	out[idKeyAsk] = box{pane.x, y, pane.w, s(lyCheckH)}
	out[idKeyAskCaption] = box{pane.x, y + s(lyCheckH), pane.w, s(lyLabelH)}
	y += s(lyCheckH+lyLabelH) + s(4)
	for _, id := range []uint16{idKeyNotify, idKeyAutoload} {
		out[id] = box{pane.x, y, pane.w, s(lyCheckRowH)}
		if !m.hidden[id] {
			y += s(lyCheckRowH)
		}
	}
	y += gap
	lw := max(nat(idKeyTagsLabel, 70), nat(idKeyExpiresLabel, 70))
	fieldW := max(pane.w-lw-gap, 0)
	row := func(label, edit uint16) {
		out[label] = box{pane.x, y + (s(lyFieldH)-s(lyLabelH))/2, lw, s(lyLabelH)}
		out[edit] = box{pane.x + lw + gap, y, fieldW, s(lyFieldH)}
		y += s(lyFieldH) + s(6)
	}
	row(idKeyTagsLabel, idKeyTags)
	row(idKeyExpiresLabel, idKeyExpires)
	out[idKeyError] = box{pane.x + lw + gap, y - s(2), fieldW, s(lyLabelH)}
	y += s(lyLabelH)
	sw := nat(idKeySave, 90)
	out[idKeySave] = box{pane.x + pane.w - sw, y, sw, s(lyButtonH)}
	out[idKeyNotesLabel] = box{pane.x, y + s(lyButtonH-lyLabelH) - s(2), max(pane.w-sw-gap, 0), s(lyLabelH)}
	y += s(lyButtonH) + s(4)
	out[idKeyNotes] = box{pane.x, y, pane.w, max(pane.y+pane.h-y, s(lyLineH*lyNotesLines+8))}
}

// keyDataLayout places the Key data view in pane.
func keyDataLayout(out map[uint16]box, pane box, m layoutMetrics, nat func(uint16, int) int) {
	s := func(v int) int { return scale(v, m.dpi) }
	dx, dw, gap, btnH, y := pane.x, pane.w, s(lyGap), s(lyButtonH), pane.y
	// A label over a read-only field, with its Copy button beside the field.
	// The buttons are the same width, so that the fields end together.
	cw := max(nat(idMainCopyFp, 72), nat(idMainCopyPub, 72), nat(idMainAttachCert, 72))
	field := func(label, edit, copyBtn uint16, h int) {
		out[label] = box{dx, y, dw, s(lyLabelH)}
		y += s(lyLabelH) + s(4)
		by := y // level with the top of a tall field, centred on a short one
		if h < btnH {
			by = y + (h-btnH)/2
		}
		out[copyBtn] = box{dx + dw - cw, by, cw, btnH}
		out[edit] = box{dx, y, max(dw-cw-gap, 0), h}
		y += max(h, btnH) + s(12)
	}
	// The public key's field is as tall as the key wraps to, up to a limit
	// and as room allows; past that it scrolls.
	fixed := 4*(s(lyLabelH)+s(4)) + 2*btnH + 3*s(12) + 2*s(8)
	room := (pane.h - fixed) / s(lyLineH)
	// The certificate's has what the public key's shortest leaves.
	certLines := max(min(m.certLines, lyCertMaxLine, room-lyPubMinLine), 1)
	lines := max(min(m.pubLines, lyPubMaxLine, room-certLines), lyPubMinLine)

	field(idMainFpLabel, idMainFp, idMainCopyFp, s(lyFieldH))
	field(idMainPubLabel, idMainPub, idMainCopyPub, s(lyLineH)*lines+s(8))
	field(idMainCertLabel, idMainCert, idMainAttachCert, s(lyLineH)*certLines+s(8))
	// Where the key came from, with a button to show it in Explorer level
	// with it, at the right as the Copy buttons are.
	out[idMainFromLabel] = box{dx, y, dw, s(lyLabelH)}
	y += s(lyLabelH) + s(4)
	ow := nat(idMainOpenFrom, 90)
	out[idMainOpenFrom] = box{dx + dw - ow, y, ow, btnH}
	out[idMainFrom] = box{dx, y + (btnH-s(lyLabelH))/2, max(dw-ow-gap, 0), s(lyLabelH)}
}

// splitWidth is the width of the left pane of a body inner wide: five
// twelfths, within limits, leaving the right pane its narrowest.
func splitWidth(inner, dpi int) int {
	s := func(v int) int { return scale(v, dpi) }
	w := min(max((inner-s(lyMargin))*5/12, s(lyListMinW)), s(lyListMaxW))
	if inner-w-s(lyMargin) < s(lyDetailMinW) {
		w = max(inner-s(lyMargin)-s(lyDetailMinW), s(lyListMinW))
	}
	return w
}

// cardKit places a card page's parts, down a pane from y.
type cardKit struct {
	out     map[uint16]box
	m       layoutMetrics
	x, w, y int
}

func (k *cardKit) s(v int) int { return scale(v, k.m.dpi) }

func (k *cardKit) nat(id uint16, fallback int) int {
	if w, ok := k.m.natural[id]; ok {
		return w
	}
	return k.s(fallback)
}

// header places a section's header, after a gap unless it is the first.
func (k *cardKit) header(id uint16, first bool) {
	if !first {
		k.y += k.s(lySectionGap)
	}
	k.out[id] = box{k.x, k.y, k.w, k.s(lyLabelH)}
	k.y += k.s(lyHeaderH)
}

// line places a label a line high across the pane.
func (k *cardKit) line(id uint16) {
	k.out[id] = box{k.x, k.y, k.w, k.s(lyLabelH)}
	k.y += k.s(lyLabelH)
}

// card places a title over a caption at the left and controls, each ctrlW
// wide, at the right, centred on the card.
func (k *cardKit) card(title, caption uint16, ctrlW int, controls ...uint16) {
	gap, h := k.s(lyGap), k.s(lyCardH)
	cx := k.x + k.w
	for i := len(controls) - 1; i >= 0; i-- {
		cx -= ctrlW
		k.out[controls[i]] = box{cx, k.y + (h-k.s(lyButtonH))/2, ctrlW, k.s(lyButtonH)}
		cx -= gap
	}
	tw := max(cx-k.x, 0)
	k.out[title] = box{k.x, k.y + (h-2*k.s(lyLabelH))/2, tw, k.s(lyLabelH)}
	k.out[caption] = box{k.x, k.y + h/2, tw, k.s(lyLabelH)}
	k.y += h
}

// field places a title over an edit box, with a button at its right, and a
// caption below, which says what is wrong with it when something is.
func (k *cardKit) field(title, edit, button, caption uint16, btnW int) {
	gap, btnH, fieldH := k.s(lyGap), k.s(lyButtonH), k.s(lyFieldH)
	k.line(title)
	k.y += k.s(4)
	k.out[button] = box{k.x + k.w - btnW, k.y, btnW, btnH}
	k.out[edit] = box{k.x, k.y + (btnH-fieldH)/2, max(k.w-btnW-gap, 0), fieldH}
	k.y += btnH + k.s(2)
	k.line(caption)
}

// widest is the widest of ids' natural widths, and at least a card button's.
func (k *cardKit) widest(ids ...uint16) int {
	w := k.s(lyCardBtnW)
	for _, id := range ids {
		w = max(w, k.nat(id, lyCardBtnW))
	}
	return w
}

// vaultLayout places the Vault page in body: on the left its state, with
// the primary button, and its facts; on the right its cards.
func vaultLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	lw := splitWidth(body.w, m.dpi)
	left := &cardKit{out: out, m: m, x: body.x, w: lw, y: body.y}

	pw := left.widest(idMainCreateVault)
	out[idMainCreateVault] = box{body.x + lw - pw, body.y, pw, btnH}
	out[idVaultTitle] = box{body.x, body.y, max(lw-pw-gap, 0), s(lyDetailH)}
	// The explanation starts below the button, and may wrap twice.
	out[idVaultSub] = box{body.x, body.y + btnH + s(4), lw, 3 * s(lyLabelH)}
	y := body.y + btnH + s(4) + 3*s(lyLabelH) + s(lyMargin)

	labelW := min(s(lyRowLabelW), lw/3)
	for i := range vaultRowCount {
		out[vaultRowLabel(i)] = box{body.x, y, labelW, s(lyLabelH)}
		out[vaultRowValue(i)] = box{body.x + labelW + gap, y, max(lw-labelW-gap, 0), s(lyLabelH)}
		if !m.hidden[vaultRowLabel(i)] {
			y += s(lyRowH)
		}
	}
	y += s(lyGap)
	x := body.x
	for _, id := range []uint16{idVaultOpenFolder, idVaultCopyPath} {
		w := left.nat(id, 110)
		out[id] = box{x, y, w, btnH}
		x += w + gap
	}

	rx := body.x + lw + s(lyMargin)
	k := &cardKit{out: out, m: m, x: rx, w: max(body.x+body.w-rx, 0), y: body.y}
	bw := k.widest(vaultCardButtons...)
	k.header(idVaultSecHeader, true)
	k.card(idVaultPasswdTitle, idVaultPasswdCaption, bw, idVaultPasswd)
	k.card(idVaultRecoveryTitle, idVaultRecoveryCaption, bw, idVaultRecovery)

	for _, id := range []uint16{idVaultHello, idVaultSignIn} {
		out[id] = box{k.x, k.y, k.w, s(24)}
		k.y += s(24)
	}
	k.line(idVaultHelloCaption)
	k.card(idVaultAskTitle, idVaultAskCaption, bw, idVaultAsk)

	k.header(idAutoLockTitle, false)
	k.line(idAutoLockCaption)
	for _, id := range []uint16{idAutoLockSession, idAutoLockSleep} {
		out[id] = box{k.x, k.y, k.w, s(24)}
		k.y += s(24)
	}
	// A drop-down's height is its list's when open; the closed box is as
	// tall as the font makes it, about a field.
	cw := min(bw, k.w)
	out[idAutoLockIdle] = box{k.x + k.w - cw, k.y + s(2), cw, s(160)}
	out[idAutoLockIdleLabel] = box{k.x, k.y + s(2) + (s(lyFieldH)-s(lyLabelH))/2, max(k.w-cw-gap, 0), s(lyLabelH)}
	k.y += s(lyFieldH) + s(4)

	k.header(idVaultFileHeader, false)
	k.card(idVaultFileTitle, idVaultFileCaption, bw, idVaultBackup, idVaultImport)
	// Beside two buttons there is no room for what they do: it goes under them.
	t := out[idVaultFileTitle]
	out[idVaultFileTitle] = box{t.x, out[idVaultBackup].y + (btnH-t.h)/2, t.w, t.h}
	k.line(idVaultFileCaption)
}

// settingsLayout places the Settings page in body: the agent, the vault and
// the tray's own settings on the left; the lists of key files and search
// folders on the right, sharing its height, then Save.
func settingsLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	lw := (body.w - s(lyMargin)) / 2
	k := &cardKit{out: out, m: m, x: body.x, w: lw, y: body.y}
	bw := k.widest(idSetSocketDefault, idSetVaultBrowse)

	k.header(idSetAgentHeader, true)
	comboW := min(s(lyComboW+28), k.w)
	k.card(idSetTypeTitle, idSetTypeCaption, comboW, idSetType)
	// The drop-down: closed, a field high, centred; open, its list.
	t := out[idSetType]
	out[idSetType] = box{t.x, t.y + (t.h-s(lyFieldH))/2, t.w, s(160)}
	k.y += s(6)
	k.field(idSetSocketTitle, idSetSocket, idSetSocketDefault, idSetSocketCaption, bw)
	out[idSetPageant] = box{k.x, k.y, k.w, s(lyCheckH)}
	k.y += s(lyCheckH)
	k.line(idSetPageantCaption)
	out[idSetCygwin] = box{k.x, k.y, k.w, s(lyCheckH)}
	k.y += s(lyCheckH)
	k.line(idSetCygwinCaption)
	out[idSetCards] = box{k.x, k.y, k.w, s(lyCheckH)}
	k.y += s(lyCheckH)
	k.line(idSetCardsCaption)

	k.header(idSetVaultHeader, false)
	k.field(idSetVaultTitle, idSetVaultPath, idSetVaultBrowse, idSetVaultCaption, bw)

	k.header(idSetTrayHeader, false)
	// In the header's row, which has the gap over it to grow into.
	mw := min(k.nat(idSetMore, 130), k.w/2)
	h := out[idSetTrayHeader]
	out[idSetMore] = box{k.x + k.w - mw, h.y - s(4), mw, s(24)}
	out[idSetTrayHeader] = box{h.x, h.y, h.w - mw - gap, h.h}
	out[idMainTheme] = box{k.x + k.w - comboW, k.y + s(3), comboW, s(160)}
	out[idMainThemeLabel] = box{k.x, k.y + s(3) + (s(lyFieldH)-s(lyLabelH))/2, max(k.w-comboW-gap, 0), s(lyLabelH)}
	k.y += btnH
	out[idMainStartup] = box{k.x, k.y, k.w, s(24)}
	k.y += s(24) + s(4)
	lw2 := min(k.nat(idSetWSL, 60), k.w/3)
	out[idSetWSL] = box{k.x, k.y, lw2, s(24)}
	out[idSetWizard] = box{k.x + lw2 + gap, k.y, min(k.nat(idSetWizard, 130), max(k.w-lw2-gap, 0)), s(24)}

	// The right: two lists that share what height there is, and Save last.
	rx := body.x + lw + s(lyMargin)
	rw := max(body.x+body.w-rx, 0)
	bottom := body.y + body.h
	sw := k.nat(idSetSave, 90)
	out[idSetSave] = box{rx + rw - sw, bottom - btnH, sw, btnH}
	dw := k.nat(idSetDiscard, 120)
	out[idSetDiscard] = box{out[idSetSave].x - gap - dw, bottom - btnH, dw, btnH}
	each := s(lyHeaderH) + s(lyLabelH) + s(4) + gap + btnH
	logging := s(lySectionGap) + s(lyHeaderH) + s(lyFieldH) + s(4) + s(24)
	listH := min(max((bottom-btnH-s(lyMargin)-body.y-s(lySectionGap)-logging-2*each)/2, s(40)), s(lyPathListH))
	r := &cardKit{out: out, m: m, x: rx, w: rw, y: body.y}
	list := func(header, caption, lst, add, remove uint16, first bool) {
		r.header(header, first)
		r.line(caption)
		r.y += s(4)
		out[lst] = box{rx, r.y, rw, listH}
		r.y += listH + gap
		aw := r.nat(add, 110)
		out[add] = box{rx, r.y, aw, btnH}
		out[remove] = box{rx + aw + gap, r.y, r.nat(remove, 90), btnH}
		r.y += btnH
	}
	list(idSetKeysHeader, idSetKeysCaption, idSetKeysList, idSetKeysAdd, idSetKeysRemove, true)
	list(idSetDirsHeader, idSetDirsCaption, idSetDirsList, idSetDirsAdd, idSetDirsRemove, false)

	// How much the agent records, and the panel that shows it.
	r.header(idLogHeader, false)
	lcw := min(s(lyComboW), rw)
	out[idLogLevel] = box{rx + rw - lcw, r.y, lcw, s(160)}
	out[idLogLevelLabel] = box{rx, r.y + (s(lyFieldH)-s(lyLabelH))/2, max(rw-lcw-gap, 0), s(lyLabelH)}
	r.y += s(lyFieldH) + s(4)
	out[idLogShow] = box{rx, r.y, rw, s(24)}
}
