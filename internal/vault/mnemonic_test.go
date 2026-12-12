package vault

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/tyler-smith/go-bip39"
)

// TestMnemonicsAreBIP39s: a phrase made here is go-bip39's for the same
// entropy, at every length, and both agree on which phrases are valid.
func TestMnemonicsAreBIP39s(t *testing.T) {
	for _, size := range []int{16, 20, 24, 28, 32} {
		for range 50 {
			entropy := make([]byte, size)
			_, _ = rand.Read(entropy)
			want, err := bip39.NewMnemonic(entropy)
			if err != nil {
				t.Fatal(err)
			}
			got := mnemonicFromEntropy(entropy)
			if string(got) != want {
				t.Fatalf("entropy %x:\n got %q\nwant %q", entropy, got, want)
			}
			if !validMnemonic(got) {
				t.Errorf("%q: want valid", got)
			}
			// Another last word mostly breaks the checksum, as go-bip39 agrees.
			words := strings.Fields(want)
			words[len(words)-1] = map[bool]string{true: "zoo", false: "abandon"}[words[len(words)-1] == "abandon"]
			other := strings.Join(words, " ")
			if validMnemonic([]byte(other)) != bip39.IsMnemonicValid(other) {
				t.Errorf("%q: valid %v, go-bip39 says %v", other, validMnemonic([]byte(other)), bip39.IsMnemonicValid(other))
			}
			securemem.Free(got)
		}
	}
}

func TestGenerateRecoveryMnemonic(t *testing.T) {
	m, err := GenerateRecoveryMnemonic()
	if err != nil {
		t.Fatal(err)
	}
	defer securemem.Free(m)
	if n := len(strings.Fields(string(m))); n != 24 || !bip39.IsMnemonicValid(string(m)) {
		t.Errorf("%q: want 24 valid words, got %d", m, n)
	}
}

func TestValidMnemonicRefuses(t *testing.T) {
	good := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	for _, m := range []string{
		"", "abandon", good + " abandon", // too few, too many
		strings.Replace(good, "about", "abandon", 1), // checksum
		strings.Replace(good, "about", "aboutt", 1),  // not a word
		strings.Replace(good, " ", "  ", 1),          // not normalized
		strings.ToUpper(good),
	} {
		if validMnemonic([]byte(m)) {
			t.Errorf("%q: want invalid", m)
		}
	}
	if !validMnemonic([]byte(good)) {
		t.Errorf("%q: want valid", good)
	}
}

func TestNormalizeMnemonic(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		" \t\n":            "",
		"  one two\n":      "one two",
		"one\r\n\ttwo   x": "one two x",
		" Abandon ZOO ":    "abandon zoo",
	} {
		got := normalizeMnemonic([]byte(in))
		if string(got) != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		securemem.Free(got)
	}
}
