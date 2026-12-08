package tray

import (
	"slices"
	"testing"
)

func overlaps(a, b box) bool {
	return a.x < b.x+b.w && b.x < a.x+a.w && a.y < b.y+b.h && b.y < a.y+a.h
}

func TestMainLayoutFitsAtEverySize(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		m := layoutMetrics{dpi: dpi, pubLines: 3}
		mw, mh := mainMinSize(m)
		for _, size := range [][2]int{{mw, mh}, {mw + 300, mh + 200}, {3 * mw, 2 * mh}} {
			boxes := mainLayout(size[0], size[1], m)
			for id, b := range boxes {
				h := b.h
				if isDropDown(id) {
					h = scale(lyFieldH, dpi) // the rest is its drop-down
				}
				if id == idMainVersion && b.w == 0 {
					continue // it gives way when there is no room
				}
				if b.x < 0 || b.y < 0 || b.w <= 0 || h <= 0 || b.x+b.w > size[0] || b.y+h > size[1] {
					t.Errorf("dpi %d, %dx%d: control %d at %+v falls outside the window", dpi, size[0], size[1], id, b)
				}
			}
			// The details pane sits beside the list, its content above the status line.
			list, status := boxes[idMainList], boxes[idMainStatus]
			for _, id := range append([]uint16{idMainDetailTitle, idMainFp, idMainPub, idMainCopyPub, idMainRemove}, detailButtons...) {
				b := boxes[id]
				if overlaps(b, list) {
					t.Errorf("dpi %d, %dx%d: control %d overlaps the list", dpi, size[0], size[1], id)
				}
				if b.y+b.h > status.y {
					t.Errorf("dpi %d, %dx%d: control %d runs into the status line", dpi, size[0], size[1], id)
				}
			}
			// No two buttons overlap.
			var buttons []uint16
			for id := range buttonGlyphs {
				buttons = append(buttons, id)
			}
			buttons = append(buttons, idMainLock, idMainAgentToggle, idMainLoad, idMainTabKeys, idMainTabVault, idMainTabActivity, idMainTabHosts, idMainTabConnections, idMainTabSettings)
			for i, a := range buttons {
				for _, b := range buttons[i+1:] {
					// The pages share the body; only one is shown.
					if pageOfControl(a) != pageOfControl(b) || viewOfControl(a)*viewOfControl(b) == 2 {
						continue
					}
					if overlaps(boxes[a], boxes[b]) {
						t.Errorf("dpi %d, %dx%d: buttons %d and %d overlap", dpi, size[0], size[1], a, b)
					}
				}
			}
		}
	}
}

func TestMainLayoutGivesSpaceToTheList(t *testing.T) {
	m := layoutMetrics{dpi: 96}
	small := mainLayout(900, 600, m)
	big := mainLayout(1400, 900, m)
	if big[idMainList].h <= small[idMainList].h {
		t.Error("a taller window does not make the list taller")
	}
	if big[idMainPub].w <= small[idMainPub].w {
		t.Error("a wider window does not widen the details")
	}
	if big[idMainList].w > scale(lyListMaxW, 96) {
		t.Errorf("the list grew to %d, past its widest", big[idMainList].w)
	}
}

func TestMainLayoutHiddenButtonsGiveUpTheirPlace(t *testing.T) {
	m := layoutMetrics{dpi: 96, hidden: map[uint16]bool{idMainAdd: true}}
	boxes := mainLayout(1000, 700, m)
	if boxes[idMainCreateKey].x != scale(lyMargin, 96) {
		t.Errorf("create key at x %d, want it where Add was", boxes[idMainCreateKey].x)
	}
	right := 1000 - scale(lyMargin, 96)
	if b := boxes[idMainAgentToggle]; b.x+b.w != right {
		t.Errorf("start/stop ends at %d, want the margin at %d", b.x+b.w, right)
	}
}

func TestMainLayoutWrapsNarrowDetails(t *testing.T) {
	wide := map[uint16]int{}
	for _, id := range append(detailButtons, idMainRemove) {
		wide[id] = 160
	}
	m := layoutMetrics{dpi: 96, natural: wide}
	mw, mh := mainMinSize(m)
	boxes := mainLayout(mw, mh, m)
	first, last := boxes[detailButtons[0]], boxes[idMainRemove]
	if last.y <= first.y {
		t.Error("buttons too wide for one row did not wrap")
	}
	dx := boxes[idMainDetailTitle].x
	for _, id := range append(detailButtons, idMainRemove) {
		if b := boxes[id]; b.x < dx || b.x+b.w > dx+boxes[idMainDetailTitle].w {
			t.Errorf("button %d at %+v leaves the details pane", id, b)
		}
	}
}

func TestPublicKeyFieldGrowsWithTheKey(t *testing.T) {
	short := mainLayout(1000, 800, layoutMetrics{dpi: 96, pubLines: 1})
	long := mainLayout(1000, 800, layoutMetrics{dpi: 96, pubLines: 5})
	huge := mainLayout(1000, 800, layoutMetrics{dpi: 96, pubLines: 50})
	if long[idMainPub].h <= short[idMainPub].h {
		t.Error("a key that wraps to more lines does not get a taller field")
	}
	if huge[idMainPub].h != long[idMainPub].h+scale(lyLineH, 96) {
		t.Errorf("field for a huge key is %d tall; it should stop at %d lines and scroll", huge[idMainPub].h, lyPubMaxLine)
	}
}

// pageOfControl is the page a control is on: 0 for Keys and what every page
// shares, 1 for Vault, 2 for Settings.
func pageOfControl(id uint16) int {
	switch {
	case vaultPage[id]:
		return 1
	case settingsPage[id]:
		return 2
	case activityPage[id]:
		return 3
	case hostsPage[id]:
		return 4
	case connectionsPage[id]:
		return 5
	}
	return 0
}

// viewOfControl is the view of the details pane a control is in: 0 for what
// is in both, or elsewhere.
func viewOfControl(id uint16) int {
	switch {
	case slices.Contains(detailsControls, id):
		return 1
	case slices.Contains(dataControls, id):
		return 2
	}
	return 0
}

func isDropDown(id uint16) bool {
	return id == idMainTheme || id == idAutoLockIdle || id == idSetType || id == idAskMode || id == idAppLock || id == idAppUnlock || id == idAppTerminal || id == idAppMobaOpen || id == idLogLevel || id == idMainProfile
}

func TestFooterGivesWayToSelftest(t *testing.T) {
	m := layoutMetrics{dpi: 96, natural: map[uint16]int{idMainVersion: 900}}
	mw, mh := mainMinSize(m)
	boxes := mainLayout(mw, mh, m)
	if a, b := boxes[idMainSelftest], boxes[idMainVersion]; b.w > 0 && overlaps(a, b) {
		t.Errorf("the version %+v runs into selftest %+v", b, a)
	}
}

// However wide the window, the Vault page's buttons stay near their labels.
func TestVaultCardsStayNarrow(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		boxes := mainLayout(scale(2400, dpi), scale(900, dpi), layoutMetrics{dpi: dpi})
		title := boxes[idVaultPasswdTitle]
		for _, id := range []uint16{idVaultPasswd, idVaultRecovery, idAutoLockIdle, idVaultImport} {
			if b := boxes[id]; b.x+b.w != title.x+scale(lyCardMaxW, dpi) {
				t.Errorf("dpi %d: %d ends %d from its label", dpi, id, b.x+b.w-title.x)
			}
		}
	}
}

// TestCardPagesFitAtEverySize checks the pages of one view: inside the
// window, between the tabs and the status line, and nothing on a page over
// anything else on it.
func TestCardPagesFitAtEverySize(t *testing.T) {
	for _, page := range []map[uint16]bool{vaultPage, activityPage, hostsPage, connectionsPage} {
		for _, dpi := range []int{96, 144, 192} {
			m := layoutMetrics{dpi: dpi}
			mw, mh := mainMinSize(m)
			for _, size := range [][2]int{{mw, mh}, {mw + 300, mh + 200}, {3 * mw, 2 * mh}} {
				boxes := mainLayout(size[0], size[1], m)
				status, tabs := boxes[idMainStatus], boxes[idMainTabVault]
				var ids []uint16
				for id := range page {
					ids = append(ids, id)
				}
				closed := func(id uint16) box {
					b := boxes[id]
					if isDropDown(id) {
						b.h = scale(lyFieldH, dpi)
					}
					return b
				}
				for i, a := range ids {
					b := closed(a)
					if b.x < 0 || b.w <= 0 || b.x+b.w > size[0] {
						t.Errorf("dpi %d, %dx%d: control %d at %+v falls outside the window", dpi, size[0], size[1], a, b)
					}
					if b.y < tabs.y+tabs.h || b.y+b.h > status.y {
						t.Errorf("dpi %d, %dx%d: control %d at %+v is not between the tabs and the status line", dpi, size[0], size[1], a, b)
					}
					for _, c := range ids[i+1:] {
						if overlaps(b, closed(c)) {
							t.Errorf("dpi %d, %dx%d: controls %d and %d overlap", dpi, size[0], size[1], a, c)
						}
					}
				}
			}
		}
	}
}

func TestVaultCardButtonsLineUp(t *testing.T) {
	for _, width := range []int{900, 1400} {
		boxes := mainLayout(width, 700, layoutMetrics{dpi: 96, natural: map[uint16]int{idVaultPasswd: 90, idVaultImport: 150}})
		right, w := boxes[idVaultPasswd].x+boxes[idVaultPasswd].w, boxes[idVaultPasswd].w
		for _, id := range []uint16{idVaultRecovery, idVaultImport} {
			if b := boxes[id]; b.x+b.w != right || b.w != w {
				t.Errorf("width %d: card button %d at %+v; want %d wide, ending at %d", width, id, b, w, right)
			}
		}
		if w < 150 {
			t.Errorf("card buttons are %d wide, narrower than the widest's 150", w)
		}
		if boxes[idVaultBackup].w != w {
			t.Error("the backup button is not as wide as the rest")
		}
	}
}

func TestVaultLayoutClosesUpHiddenRows(t *testing.T) {
	all := mainLayout(1000, 700, layoutMetrics{dpi: 96})
	hidden := map[uint16]bool{}
	for i := 3; i < vaultRowCount; i++ {
		hidden[vaultRowLabel(i)], hidden[vaultRowValue(i)] = true, true
	}
	few := mainLayout(1000, 700, layoutMetrics{dpi: 96, hidden: hidden})
	if few[idVaultOpenFolder].y >= all[idVaultOpenFolder].y {
		t.Errorf("hiding rows does not move the file's buttons up: %d, then %d", all[idVaultOpenFolder].y, few[idVaultOpenFolder].y)
	}
	if few[idVaultOpenFolder].y <= few[vaultRowValue(2)].y {
		t.Error("the file's buttons are not below the last row shown")
	}
	if few[idMainCreateVault] != all[idMainCreateVault] || few[idVaultPasswd] != all[idVaultPasswd] {
		t.Error("Create vault or the cards moved with the facts")
	}
}

func TestHeaderButtonsRightToLeft(t *testing.T) {
	boxes := mainLayout(1000, 700, layoutMetrics{dpi: 96})
	stop, restart, lock := boxes[idMainAgentToggle], boxes[idMainRestart], boxes[idMainLock]
	if !(lock.x+lock.w <= restart.x && restart.x+restart.w <= stop.x) || lock.y != stop.y {
		t.Errorf("want lock, restart, stop from left to right on one row: %+v %+v %+v", lock, restart, stop)
	}
	if a := boxes[idMainAgent]; a.x+a.w > lock.x {
		t.Error("the agent's name runs under the lock button")
	}
	// Hidden, it gives its place to the name.
	hidden := mainLayout(1000, 700, layoutMetrics{dpi: 96, hidden: map[uint16]bool{idMainLock: true}})
	if hidden[idMainAgent].w <= boxes[idMainAgent].w {
		t.Error("a hidden lock button keeps its place")
	}
}

func TestCreateVaultInTheCorner(t *testing.T) {
	boxes := mainLayout(1000, 700, layoutMetrics{dpi: 96})
	p, title := boxes[idMainCreateVault], boxes[idVaultTitle]
	if p.y != title.y || p.x < title.x+title.w {
		t.Errorf("create vault %+v is not at the right of the title %+v", p, title)
	}
	if p.x+p.w > boxes[idVaultSecHeader].x {
		t.Error("create vault runs into the cards")
	}
}

func TestDetailFieldsEndTogether(t *testing.T) {
	boxes := mainLayout(1000, 700, layoutMetrics{dpi: 96, natural: map[uint16]int{idMainCopyFp: 74, idMainCopyPub: 74, idMainAttachCert: 90}})
	for _, id := range []uint16{idMainPub, idMainCert} {
		if boxes[id].x != boxes[idMainFp].x || boxes[id].w != boxes[idMainFp].w {
			t.Errorf("%d is at %+v, the fingerprint at %+v", id, boxes[id], boxes[idMainFp])
		}
	}
}

// TestKeyViewsFit checks the details pane's two views: beside the list, above
// the status line, and nothing in a view over anything else in it.
func TestKeyViewsFit(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		for _, hidden := range []map[uint16]bool{nil, {idKeyAutoload: true, idMainRemove: true}} {
			m := layoutMetrics{dpi: dpi, pubLines: 3, certLines: 6, hidden: hidden, natural: map[uint16]int{
				idKeyCopy: scale(104, dpi), idMainLoad: scale(96, dpi), idMainRename: scale(108, dpi), idMainRemove: scale(104, dpi)}}
			mw, mh := mainMinSize(m)
			for _, size := range [][2]int{{mw, mh}, {mw + 300, mh + 200}, {3 * mw, 2 * mh}} {
				boxes := mainLayout(size[0], size[1], m)
				for name, view := range map[string][]uint16{"details": detailsControls, "data": dataControls} {
					ids := append(slices.Clone(paneControls), view...)
					for i, a := range ids {
						b := boxes[a]
						if hidden[a] {
							continue
						}
						if b.w <= 0 || b.h <= 0 || b.x+b.w > size[0]-scale(lyMargin, dpi) || b.y+b.h > boxes[idMainStatus].y || overlaps(b, boxes[idMainList]) {
							t.Errorf("%s at dpi %d, %v: %d is at %+v", name, dpi, size, a, b)
						}
						for _, c := range ids[i+1:] {
							if !hidden[c] && overlaps(b, boxes[c]) {
								t.Errorf("%s at dpi %d, %v: %d and %d overlap", name, dpi, size, a, c)
							}
						}
					}
				}
			}
		}
	}
}
