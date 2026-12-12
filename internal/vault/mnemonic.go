package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sync"

	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/tyler-smith/go-bip39/wordlists"
)

// A recovery phrase is kept as bytes in secure memory from when it is made,
// or received, until it is used. go-bip39 works through big.Ints and gives
// the phrase as a string, words joined, none of which can be cleared; here
// the words are written straight into a buffer from securemem.New, and a
// phrase is checked the same way. The phrases are BIP-39's, English, word
// for word.

// wordIndex is each English BIP-39 word's index.
var wordIndex = sync.OnceValue(func() map[string]uint16 {
	m := make(map[string]uint16, len(wordlists.English))
	for i, w := range wordlists.English {
		m[w] = uint16(i)
	}
	return m
})

// GenerateRecoveryMnemonic returns a new 24-word BIP-39 mnemonic (256-bit
// entropy), in memory from securemem.New for the caller to securemem.Free.
func GenerateRecoveryMnemonic() ([]byte, error) {
	var phrase []byte
	var err error
	securemem.Do(func() {
		entropy := securemem.New(32)
		defer securemem.Free(entropy)
		if _, err = rand.Read(entropy); err != nil {
			err = fmt.Errorf("vault: generate entropy: %w", err)
			return
		}
		phrase = mnemonicFromEntropy(entropy)
	})
	return phrase, err
}

// mnemonicFromEntropy is BIP-39's phrase for entropy (16 to 32 bytes, a
// multiple of 4), in memory from securemem.New.
func mnemonicFromEntropy(entropy []byte) []byte {
	words := len(entropy) * 8 * 33 / 32 / 11
	bits := securemem.New(len(entropy) + 1) // the entropy, then its checksum
	defer securemem.Free(bits)
	copy(bits, entropy)
	sum := sha256.Sum256(entropy)
	bits[len(entropy)] = sum[0] // at most 8 bits of it are used
	clear(sum[:])

	n := words - 1 // the spaces
	for i := range words {
		n += len(wordlists.English[index11(bits, i)])
	}
	phrase := securemem.New(n)
	at := 0
	for i := range words {
		if i > 0 {
			phrase[at] = ' '
			at++
		}
		at += copy(phrase[at:], wordlists.English[index11(bits, i)])
	}
	return phrase
}

// index11 is the i'th 11-bit number in bits, most significant bit first.
func index11(bits []byte, i int) int {
	v := 0
	for b := 11 * i; b < 11*i+11; b++ {
		v = v<<1 | int(bits[b/8]>>(7-b%8)&1)
	}
	return v
}

// normalizeMnemonic is m with its whitespace collapsed to single spaces,
// none at either end, and in lower case, as typed phrases are taken (BIP-39's
// English words are all lower case ASCII), in memory from
// securemem.New for the caller to securemem.Free. Empty for none is nil.
func normalizeMnemonic(m []byte) []byte {
	words := bytes.Fields(m) // slices of m: nothing copied
	if len(words) == 0 {
		return nil
	}
	n := len(words) - 1
	for _, w := range words {
		n += len(w)
	}
	out := securemem.New(n)
	at := 0
	for i, w := range words {
		if i > 0 {
			out[at] = ' '
			at++
		}
		for _, c := range w {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out[at] = c
			at++
		}
	}
	return out
}

// validMnemonic is whether m, normalized, is a BIP-39 phrase: 12 to 24
// English words, a multiple of 3, whose checksum is right.
func validMnemonic(m []byte) bool {
	words := bytes.Split(m, []byte{' '})
	if len(words) < 12 || len(words) > 24 || len(words)%3 != 0 {
		return false
	}
	valid := false
	securemem.Do(func() {
		bits := securemem.New(len(words)*11/8 + 1)
		defer securemem.Free(bits)
		index := wordIndex()
		for i, w := range words {
			v, ok := index[string(w)] // looked up, not copied
			if !ok {
				return
			}
			for b := range 11 {
				if v>>(10-b)&1 == 1 {
					at := 11*i + b
					bits[at/8] |= 1 << (7 - at%8)
				}
			}
		}
		checksumBits := len(words) * 11 / 33
		entropy := bits[:checksumBits*4] // 32 bits of entropy to each checksum bit
		sum := sha256.Sum256(entropy)
		mask := byte(0xff) << (8 - checksumBits)
		valid = bits[len(entropy)]&mask == sum[0]&mask
		clear(sum[:])
	})
	return valid
}
