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

func TestPanelPlace(t *testing.T) {
	work := rect{0, 0, 1920, 1040}
	for _, tc := range []struct {
		name       string
		main, want rect
	}{
		{"room at the right", rect{100, 50, 1000, 650}, rect{1000, 50, 1400, 650}},
		{"only at the left", rect{900, 50, 1800, 650}, rect{500, 50, 900, 650}},
		{"maximized", work, rect{1520, 0, 1920, 1040}},
		{"neither side", rect{200, 10, 1700, 900}, rect{1300, 10, 1700, 900}},
		{"half off the right", rect{1500, 10, 2400, 900}, rect{1100, 10, 1500, 900}},
		{"half off the left", rect{-600, 10, 300, 900}, rect{300, 10, 700, 900}},
		{"half below", rect{100, 700, 1000, 1400}, rect{1000, 700, 1400, 1040}},
	} {
		if got := panelPlace(tc.main, work, 400); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	// A screen left of the main one, and one narrower than the panel.
	if got := panelPlace(rect{-1800, 0, -900, 600}, rect{-1920, 0, 0, 1040}, 400); got != (rect{-900, 0, -500, 600}) {
		t.Errorf("second screen: %+v", got)
	}
	if got := panelPlace(rect{0, 0, 300, 300}, rect{0, 0, 300, 300}, 400); got != (rect{0, 0, 300, 300}) {
		t.Errorf("small screen: %+v", got)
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
