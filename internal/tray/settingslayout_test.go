package tray

import (
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
)

// TestCategoriesFit checks each category, with captions that take two lines
// and with ones that take one: inside the window, above the status line, and
// nothing over anything else.
func TestCategoriesFit(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		for _, natural := range []map[uint16]int{nil, func() map[uint16]int {
			m := map[uint16]int{}
			for id := range settingsCaptionIDs {
				m[id] = 10
			}
			return m
		}()} {
			m := layoutMetrics{dpi: dpi, natural: natural}
			mw, mh := mainMinSize(m)
			for _, size := range [][2]int{{mw, mh}, {mw + 300, mh + 200}, {3 * mw, 2 * mh}} {
				boxes := mainLayout(size[0], size[1], m)
				closed := func(id uint16) box {
					b := boxes[id]
					if isDropDown(id) {
						b.h = scale(lyFieldH, dpi)
					}
					return b
				}
				for i, c := range categories {
					ids := append(categoryControls(i), idCatList)
					for j, a := range ids {
						b := closed(a)
						if b.w <= 0 || b.h <= 0 || b.x < 0 || b.x+b.w > size[0]-scale(lyMargin, dpi) ||
							b.y < boxes[idMainTabLine].y || b.y+b.h > boxes[idMainStatus].y {
							t.Errorf("%s, dpi %d, %v: %d is at %+v", c.name, dpi, size, a, b)
						}
						for _, other := range ids[j+1:] {
							if overlaps(b, closed(other)) {
								t.Errorf("%s, dpi %d, %v: %d and %d overlap", c.name, dpi, size, a, other)
							}
						}
					}
				}
			}
		}
	}
}

// Every control at the right is as wide as the others, and ends with them.
func TestSettingsControlsLineUp(t *testing.T) {
	boxes := mainLayout(1000, 800, layoutMetrics{dpi: 96})
	want := boxes[idMainTheme]
	for _, c := range categories {
		for _, r := range c.rows {
			if r.kind != rowButton && r.kind != rowCombo {
				continue
			}
			if b := boxes[r.control]; b.w != want.w || b.x != want.x {
				t.Errorf("%s: %d is at %+v, want it as %+v", c.name, r.control, b, want)
			}
			if h := boxes[r.control].h; r.kind == rowButton && h != lyButtonH {
				t.Errorf("%s: button %d is %d high", c.name, r.control, h)
			}
		}
	}
}

// The tab order of each category is the order it is read in, and what a
// setting has is all in one.
func TestSettingsTabOrderFollowsTheRows(t *testing.T) {
	_, _, ids, classes, _ := readTemplate(t, mainTemplate())
	boxes := mainLayout(1000, 800, layoutMetrics{dpi: 96})
	seen := map[uint16]string{}
	for i, c := range categories {
		in := categoryControls(i)
		for _, id := range in {
			if was := seen[id]; was != "" && id != idSetSave && id != idSetDiscard {
				t.Errorf("%d is in %s and %s", id, was, c.name)
			}
			seen[id] = c.name
		}
		last := -1
		for j, id := range ids {
			if !slices.Contains(in, id) || classes[j] == classStatic {
				continue
			}
			if y := boxes[id].y; y < last-lyButtonH/2 { // a button is centred on its row
				t.Errorf("%s: %d comes after what is below it", c.name, id)
			} else {
				last = y
			}
		}
	}
}

// Each field and drop-down follows its title, which names it.
func TestSettingsAreNamed(t *testing.T) {
	_, _, ids, _, texts := readTemplate(t, mainTemplate())
	for _, c := range categories {
		for _, r := range c.rows {
			i := slices.Index(ids, r.title)
			if i < 0 || texts[i] == "" {
				t.Errorf("%s: %d has no text", c.name, r.title)
			}
			if r.control != 0 && ids[i+1] != r.control {
				t.Errorf("%s: %d does not follow its title", c.name, r.control)
			}
		}
	}
}

func TestSettingsListsShareTheHeight(t *testing.T) {
	small := mainLayout(900, 740, layoutMetrics{dpi: 96})
	big := mainLayout(900, 900, layoutMetrics{dpi: 96})
	if big[idSetKeysList].h <= small[idSetKeysList].h {
		t.Error("a taller window does not make the lists taller")
	}
	if big[idSetKeysList].h != big[idSetDirsList].h {
		t.Error("the two lists are not the same height")
	}
	if s := big[idSetSave]; s.y < big[idSetDirsRemove].y+big[idSetDirsRemove].h {
		t.Error("Save is not below the lists")
	}
}

func TestEditedCategories(t *testing.T) {
	saved := config.CoreSettings{AgentType: "keys", SocketPath: "x", KeyPaths: []string{"k"}}
	edit := cloneForTest(saved)
	if got := editedCategories(saved, edit); got != [2]bool{} {
		t.Errorf("nothing changed: %v", got)
	}
	edit.KeyPaths = []string{"k", "l"}
	if got := editedCategories(saved, edit); got != [2]bool{false, true} {
		t.Errorf("a file added: %v", got)
	}
	edit.SocketPath = "y"
	if got := editedCategories(saved, edit); got != [2]bool{true, true} {
		t.Errorf("and the pipe: %v", got)
	}
	if got := categoryLabel(catAgent, [2]bool{true, false}); got != "Agent (not saved)" {
		t.Errorf("says %q", got)
	}
	if got := categoryLabel(catGeneral, [2]bool{true, true}); got != "General" {
		t.Errorf("says %q", got)
	}
}

func cloneForTest(s config.CoreSettings) config.CoreSettings {
	s.KeyPaths = slices.Clone(s.KeyPaths)
	return s
}

func TestCategoryOf(t *testing.T) {
	for id, want := range map[uint16][2]int{
		idSetSocketCaption: {catAgent, idSetSocket}, idSetDirsCaption: {catKeys, idSetDirsList},
		idAskMode: {catApproval, idAskMode}, idSetPageantCaption: {catAgent, idSetPageant},
	} {
		if cat, focus := categoryOf(id); cat != want[0] || int(focus) != want[1] {
			t.Errorf("%d is in %d, focus on %d", id, cat, focus)
		}
	}
}

// One [tray] setting is saved whatever is wrong with the others.
func TestAppChange(t *testing.T) {
	old := config.TrayConfig{HotkeyLock: "win+alt+l", FlashOnUse: true}
	f := appFormOf(old)
	f.unlock, f.putty = "win+alt+l", true
	if c, caption, problem := appChange(old, f, idAppUnlock); problem == "" || caption != idAppUnlockCaption || c != old {
		t.Errorf("the same hotkey: %+v, %d %q", c, caption, problem)
	}
	want := old
	want.PuTTY = true
	if c, _, problem := appChange(old, f, idAppPuTTY); problem != "" || c != want {
		t.Errorf("PuTTY: %+v, %q", c, problem)
	}
	f.terminal, f.command = len(terminalChoices)-1, "no host"
	if _, caption, problem := appChange(old, f, idAppTerminal); problem == "" || caption != idAppCommandCaption {
		t.Errorf("a command with no host: %d %q", caption, problem)
	}
	f.command = "x %h"
	if c, _, problem := appChange(old, f, idAppCommand); problem != "" || c.Terminal != "custom:x %h" || !c.FlashOnUse {
		t.Errorf("a command: %+v, %q", c, problem)
	}
}

func TestGrantsMessage(t *testing.T) {
	text, height := grantsMessage([]string{"a", "b"})
	if !strings.Contains(text, "• a") || !strings.HasSuffix(text, "• b") || height != 4 {
		t.Errorf("%d: %q", height, text)
	}
	text, height = grantsMessage(slices.Repeat([]string{strings.Repeat("x", 100)}, 30))
	if !strings.HasSuffix(text, "and 22 others.") || height > maxGrantLines+1 {
		t.Errorf("%d: %q", height, text[len(text)-40:])
	}
}

// What takes something from the user is never Enter's, nor Esc's.
func TestCancelDefault(t *testing.T) {
	b := inputTemplate(inputSpec{title: "t", message: "m", okLabel: "Revoke all", noField: true, cancelDefault: true, lines: 12})
	_, offsets, ids, _, _ := readTemplate(t, b)
	for i, id := range ids {
		if def := b[offsets[i]]&bsDefPush != 0 && (id == idOK || id == idCancel); def != (id == idCancel) {
			t.Errorf("%d: default %v", id, def)
		}
	}
	for label, want := range map[string]string{"": "Cancel", "Close": "Close"} {
		_, _, ids, _, texts := readTemplate(t, inputTemplate(inputSpec{title: "t", message: "m", cancelLabel: label}))
		if got := texts[slices.Index(ids, idCancel)]; got != want {
			t.Errorf("cancel says %q, want %q", got, want)
		}
	}
	plain := inputTemplate(inputSpec{title: "t", message: "m", noField: true})
	if b[8] <= plain[8] {
		t.Error("a long message makes no taller dialog")
	}
}

// A name padded with spaces stays in its own row.
func TestGrantsMessage_padded(t *testing.T) {
	text, height := grantsMessage([]string{"a" + strings.Repeat(" ", 200) + "• github  git.exe"})
	if strings.Contains(text, "  ") || height != 3 {
		t.Errorf("%d: %q", height, text)
	}
}

func TestAskModeCaption(t *testing.T) {
	if got := askModeCaption("off", false); got != approvalCaption("off") {
		t.Errorf("off says %q", got)
	}
	if got := askModeCaption("every-use", false); !strings.Contains(got, "always ask") {
		t.Errorf("every use says %q", got)
	}
	if got := askModeCaption("off", true); !strings.Contains(got, "Restart the agent") {
		t.Errorf("says %q", got)
	}
}

// Windows takes a character the font lacks from another, measures it wrongly,
// and cuts off the start of the label. Segoe UI has these; it has no arrows
// such as the one a button that drops a menu could show.
func TestLabelsAreInTheFont(t *testing.T) {
	_, _, ids, _, texts := readTemplate(t, mainTemplate())
	for i, text := range texts {
		for _, r := range text {
			if r > 0xFF && !strings.ContainsRune("…–—‘’“”•", r) {
				t.Errorf("control %d, %q, has %q", ids[i], text, r)
			}
		}
	}
}
