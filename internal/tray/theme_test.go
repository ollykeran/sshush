package tray

import (
	"math"
	"testing"
)

func TestParseThemeChoice(t *testing.T) {
	for in, want := range map[string]ThemeChoice{
		"light": ThemeLight, "dark": ThemeDark, "system": ThemeSystem, "": ThemeSystem, "Dark": ThemeSystem, "solarized": ThemeSystem,
	} {
		if got := ParseThemeChoice(in); got != want {
			t.Errorf("ParseThemeChoice(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestThemeChoiceDark(t *testing.T) {
	tests := []struct {
		choice                   ThemeChoice
		systemDark, highContrast bool
		want                     bool
	}{
		{ThemeSystem, false, false, false},
		{ThemeSystem, true, false, true},
		{ThemeLight, true, false, false},
		{ThemeDark, false, false, true},
		{ThemeDark, true, true, false},
		{ThemeSystem, true, true, false},
	}
	for _, tc := range tests {
		if got := tc.choice.Dark(tc.systemDark, tc.highContrast); got != tc.want {
			t.Errorf("%s with system dark %v, high contrast %v: got %v, want %v", tc.choice, tc.systemDark, tc.highContrast, got, tc.want)
		}
	}
}

func TestRGBIsBGR(t *testing.T) {
	if got := rgb(0xC4, 0x2B, 0x1C); got != lightErrorText {
		t.Errorf("rgb(#c42b1c) = %#08x, want %#08x", got, lightErrorText)
	}
}

func TestToneColors(t *testing.T) {
	for _, dark := range []bool{false, true} {
		if _, ok := toneColor(ToneNeutral, dark); ok {
			t.Error("neutral has a colour of its own")
		}
		seen := map[colorRef]Tone{}
		for _, tone := range []Tone{ToneGood, ToneWarn, ToneBad} {
			c, ok := toneColor(tone, dark)
			if !ok {
				t.Errorf("tone %d has no colour", tone)
			}
			if other, dup := seen[c]; dup {
				t.Errorf("tones %d and %d share a colour", other, tone)
			}
			seen[c] = tone
		}
	}
}

func TestGlyphColor(t *testing.T) {
	good, _ := toneColor(ToneGood, false)
	bad, _ := toneColor(ToneBad, false)
	start, stop := agentGlyph(MainActions{Start: true}), agentGlyph(MainActions{Stop: true})
	if got := glyphColor(idMainAgentToggle, start, true, false); got != good {
		t.Errorf("start: got %#x, want the good tone", got)
	}
	if got := glyphColor(idMainAgentToggle, stop, true, false); got != bad {
		t.Errorf("stop: got %#x, want the bad tone", got)
	}
	if got := glyphColor(idMainRemove, buttonGlyphs[idMainRemove], true, false); got != bad {
		t.Errorf("remove: got %#x, want the bad tone", got)
	}
	if got := glyphColor(idMainAdd, buttonGlyphs[idMainAdd], true, true); got != pick(glyphText, true) {
		t.Errorf("add in dark: got %#x, want the text colour", got)
	}
	for _, dark := range []bool{false, true} {
		if got := glyphColor(idMainRemove, buttonGlyphs[idMainRemove], false, dark); got != pick(glyphDisabled, dark) {
			t.Errorf("disabled remove, dark %v: got %#x, want grey", dark, got)
		}
	}
}

func TestSchemeColor(t *testing.T) {
	pair := [2]colorRef{1, 2}
	for _, tc := range []struct {
		dark, contrast bool
		want           colorRef
	}{{false, false, 1}, {true, false, 2}, {false, true, 3}, {true, true, 3}} {
		if got := schemeColor(pair, 3, tc.dark, tc.contrast); got != tc.want {
			t.Errorf("dark %v, high contrast %v: %d, want %d", tc.dark, tc.contrast, got, tc.want)
		}
	}
}

// luminance and contrast are WCAG's.
func luminance(c colorRef) float64 {
	part := func(v colorRef) float64 {
		f := float64(v&0xFF) / 255
		if f <= 0.04045 {
			return f / 12.92
		}
		return math.Pow((f+0.055)/1.055, 2.4)
	}
	return 0.2126*part(c) + 0.7152*part(c>>8) + 0.0722*part(c>>16)
}

func contrast(a, b colorRef) float64 {
	la, lb := luminance(a), luminance(b)
	return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
}

func TestTextCanBeRead(t *testing.T) {
	window := [2]colorRef{rgb(0xF0, 0xF0, 0xF0), darkWindow}
	list := [2]colorRef{rgb(0xFF, 0xFF, 0xFF), darkField}
	for name, tc := range map[string]struct{ text, on [2]colorRef }{
		"good":           {toneColors[ToneGood], window},
		"warn":           {toneColors[ToneWarn], window},
		"bad":            {toneColors[ToneBad], window},
		"secondary":      {secondaryText, window},
		"warning":        {warnText, window},
		"error":          {errorText, window},
		"dimmed row":     {dimText, list},
		"unfocused row":  {[2]colorRef{0, darkText}, [2]colorRef{rgb(0xD9, 0xD9, 0xD9), darkSelected}},
		"dimmed, chosen": {[2]colorRef{0, darkText}, [2]colorRef{rgb(0xD9, 0xD9, 0xD9), darkSelected}},
	} {
		for i, theme := range []string{"light", "dark"} {
			if c := contrast(tc.text[i], tc.on[i]); c < 4.5 {
				t.Errorf("%s, %s: %.2f to 1", name, theme, c)
			}
		}
	}
}
