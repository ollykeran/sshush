package wincng

import (
	"encoding/binary"
	"reflect"
	"testing"
	"unicode/utf16"
)

// buildLink makes a minimal shortcut file: header, an ID list to skip, a
// LinkInfo with a local base path, then the working directory and
// arguments as Unicode strings. Windows writes the same parts, plus
// machine-specific data this parser ignores (and a test fixture should not
// carry).
func buildLink(target, workDir, args string) []byte {
	le := binary.LittleEndian
	hdr := make([]byte, 0x4C)
	le.PutUint32(hdr, 0x4C)
	le.PutUint32(hdr[0x14:], 1|2|1<<4|1<<5|1<<7) // ID list, link info, work dir, args, unicode
	out := hdr
	out = le.AppendUint16(out, 4)
	out = append(out, 0, 0, 0, 0)
	info := make([]byte, 0x1C)
	le.PutUint32(info[4:], 0x1C)
	le.PutUint32(info[8:], 1)
	le.PutUint32(info[16:], 0x1C)
	info = append(info, append([]byte(target), 0)...)
	le.PutUint32(info, uint32(len(info)))
	out = append(out, info...)
	for _, s := range []string{workDir, args} {
		u := utf16.Encode([]rune(s))
		out = le.AppendUint16(out, uint16(len(u)))
		for _, c := range u {
			out = le.AppendUint16(out, c)
		}
	}
	return out
}

func TestParseShellLink(t *testing.T) {
	data := buildLink(`C:\Program Files\PuTTY\pageant.exe`, `C:\Keys`, `--encrypted "C:\Keys\My Work.ppk" C:\Keys\home.ppk`)
	link, err := ParseShellLink(data)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPageant(link.Target) {
		t.Fatalf("target = %q", link.Target)
	}
	got := PPKArguments(SplitCommandLine(link.Arguments))
	want := []string{`C:\Keys\My Work.ppk`, `C:\Keys\home.ppk`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ppk arguments = %q, want %q", got, want)
	}
	if _, err := ParseShellLink(data[:0x60]); err == nil {
		t.Fatal("truncated link parsed")
	}
	if _, err := ParseShellLink([]byte("nope")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestSplitCommandLine(t *testing.T) {
	cases := map[string][]string{
		`a b`:                  {"a", "b"},
		`"C:\a b\c.exe" x.ppk`: {`C:\a b\c.exe`, "x.ppk"},
		`a\\"b c"`:             {`a\b c`},
		`a\"b`:                 {`a"b`},
		`  `:                   nil,
		`""`:                   {""},
	}
	for in, want := range cases {
		if got := SplitCommandLine(in); !reflect.DeepEqual(got, want) {
			t.Errorf("SplitCommandLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDedupe(t *testing.T) {
	got := dedupe([]PageantSource{{Path: `C:\K\a.ppk`}, {Path: `c:\k\A.ppk`}, {Path: ""}, {Path: `C:\K\b.ppk`}})
	if len(got) != 2 {
		t.Fatalf("dedupe = %+v", got)
	}
}
