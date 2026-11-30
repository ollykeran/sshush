package tray

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
)

func TestPanelRoom(t *testing.T) {
	screen, left, small := rect{0, 0, 1920, 1040}, rect{-1920, 0, 0, 1040}, rect{0, 0, 1280, 700}
	for _, tc := range []struct {
		name             string
		main, work, want rect
		width            int
	}{
		{"room already", rect{100, 50, 1000, 650}, screen, rect{100, 50, 1000, 650}, 440},
		{"moves left", rect{900, 50, 1800, 650}, screen, rect{580, 50, 1480, 650}, 440},
		{"panel narrows", rect{100, 10, 1700, 900}, screen, rect{0, 10, 1600, 900}, 320},
		{"filling the screen", screen, screen, rect{0, 0, 1620, 1040}, 300},
		{"small screen", rect{170, 0, 1110, 700}, small, rect{0, 0, 940, 700}, 340},
		{"half off the left", rect{-600, 10, 300, 900}, screen, rect{0, 10, 900, 900}, 440},
		{"half below", rect{100, 700, 1000, 1400}, screen, rect{100, 340, 1000, 1040}, 440},
		{"second screen", rect{-900, 0, 0, 600}, left, rect{-1340, 0, -440, 600}, 440},
	} {
		got, width := panelRoom(tc.main, tc.work, 440, 668, 300)
		if got != tc.want || width != tc.width {
			t.Errorf("%s: %+v and %d, want %+v and %d", tc.name, got, width, tc.want, tc.width)
		}
		p := panelBeside(got, width)
		if p.left != got.right || p.top != got.top || p.bottom != got.bottom || p.right > tc.work.right {
			t.Errorf("%s: the panel is at %+v", tc.name, p)
		}
	}
}

func TestPanelLayout(t *testing.T) {
	for _, dpi := range []int{96, 144, 192} {
		boxes := panelLayout(scale(panelMinW-16, dpi), scale(300, dpi), dpi)
		for a, x := range boxes {
			if a == idPanelLevel {
				x.h = scale(lyFieldH, dpi)
			}
			if x.x < 0 || x.x+x.w > scale(panelMinW-16, dpi) || x.y+x.h > scale(300, dpi) || x.w <= 0 || x.h <= 0 {
				t.Errorf("dpi %d: %d at %+v is outside", dpi, a, x)
			}
			for b, y := range boxes {
				if b == idPanelLevel {
					y.h = scale(lyFieldH, dpi)
				}
				if a != b && overlaps(x, y) {
					t.Errorf("dpi %d: %d and %d overlap", dpi, a, b)
				}
			}
		}
		_, _, ids, _, _, _ := readTemplateNames(t, panelTemplate())
		if len(ids) != len(boxes) {
			t.Errorf("%d controls, %d placed", len(ids), len(boxes))
		}
	}
}

func TestPanelText(t *testing.T) {
	now := time.Now()
	newest := []agent.Event{signed("git.exe", "c😀", now), signed("git.exe", "b😀", now.Add(-time.Second)), signed("git.exe", "a", now.Add(-time.Hour))}
	newest[0].Result, newest[0].Err = agent.ResultFailed, "locked\x1b"
	text, last := panelText(newest, now.Add(-time.Minute))
	lines := strings.Split(text, "\r\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "b😀") || !strings.Contains(lines[1], "FAILED locked") || strings.Contains(text, "\x1b") {
		t.Fatalf("text %q", text)
	}
	u := utf16.Encode([]rune(text))
	if got := string(utf16.Decode(u[last:])); got != lines[1] {
		t.Errorf("the last line starts at %d: %q", last, got)
	}
	if text, last := panelText(nil, now); text != "" || last != 0 {
		t.Errorf("empty: %q %d", text, last)
	}
}

func TestLogLevelChoices(t *testing.T) {
	for i, c := range logLevelChoices {
		if logLevelIndex(c.level) != i || !audit.ValidLevel(c.level) {
			t.Errorf("%+v", c)
		}
	}
	for cfg, want := range map[config.LogConfig]string{
		{Level: "off"}: "off", {Level: "info"}: "info", {Level: "info", ListRequests: true}: "list", {Level: "debug", ListRequests: true}: "debug",
	} {
		if got := configLogLevel(cfg); got != want {
			t.Errorf("%+v: %q, want %q", cfg, got, want)
		}
	}
}
