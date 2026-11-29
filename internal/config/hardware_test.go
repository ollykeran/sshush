package config

import (
	"strings"
	"testing"
)

func TestHardware(t *testing.T) {
	for _, tc := range []struct {
		text string
		ok   bool
	}{
		{"kind = \"cng-cert\"\nauto = true", true},
		{"kind = \"cng-cert\"\nthumbprint = \"AB\"", true},
		{"kind = \"cng-cert\"", false},
		{"kind = \"cng-cert\"\nthumbprint = \"AB\"\nauto = true", false},
		{"kind = \"pkcs11\"\nauto = true", false},
	} {
		cfg, err := LoadConfig(writeConfig(t, coreSample+"\n[[hardware]]\n"+tc.text+"\n"))
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.text, err)
		}
		if tc.ok {
			b, err := MarshalConfig(cfg)
			if err != nil || !strings.Contains(string(b), "[[hardware]]") {
				t.Errorf("not written back: %v\n%s", err, b)
			}
		}
	}
}

func TestWriteCoreSettings_cards(t *testing.T) {
	const named = "\n[[hardware]]\nkind = \"cng-cert\"\nthumbprint = \"AB\"\n# the end\n"
	path := writeConfig(t, coreSample+named)
	for _, on := range []bool{true, false, true, false} {
		s, err := ReadCoreSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		if s.Cards == on {
			t.Fatalf("already %v", on)
		}
		s.Cards = on
		if err := WriteCoreSettingsToPath(path, s); err != nil {
			t.Fatal(err)
		}
		text, cfg := readConfig(t, path)
		want := 1
		if on {
			want = 2
		}
		if len(cfg.Hardware) != want || !strings.Contains(text, named) || !strings.Contains(text, "# my sshush config") {
			t.Errorf("on=%v: %v\n%s", on, cfg.Hardware, text)
		}
	}
}

func TestSkipTouch(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, coreSample+"\n[approval]\nskip_touch = true\n"))
	if err != nil || !cfg.Approval.SkipTouch {
		t.Fatalf("%+v %v", cfg.Approval, err)
	}
	if b, _ := MarshalConfig(cfg); !strings.Contains(string(b), "skip_touch = true") {
		t.Errorf("not written back:\n%s", b)
	}
}
