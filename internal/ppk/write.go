package ppk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/ollykeran/sshush/internal/kdf/argon2"
	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
)

// Argon2 parameters for files Marshal encrypts. PuTTYgen uses the same memory
// and parallelism, and tunes passes to take about a tenth of a second; a
// fixed count keeps output reproducible in cost across machines.
const (
	writeArgonMemory      = 8192 // KiB
	writeArgonPasses      = 21
	writeArgonParallelism = 1
)

// Marshal encodes key as a version 3 PPK file with comment. A non-empty
// passphrase encrypts it with AES-256-CBC under an Argon2id-derived key, as
// PuTTYgen does; an empty one leaves it unencrypted. key is *rsa.PrivateKey,
// *ecdsa.PrivateKey, ed25519.PrivateKey or *ed25519.PrivateKey.
func Marshal(key any, comment string, passphrase []byte) ([]byte, error) {
	if strings.ContainsAny(comment, "\r\n") {
		return nil, fmt.Errorf("ppk: a comment cannot span lines")
	}
	if k, ok := key.(*ed25519.PrivateKey); ok {
		key = *k
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, fmt.Errorf("ppk: %w", err)
	}
	alg := signer.PublicKey().Type()
	if err := checkAlgorithm(alg); err != nil {
		return nil, err
	}
	public := signer.PublicKey().Marshal()
	private, err := privateBlob(key)
	if err != nil {
		return nil, err
	}
	defer clear(private)

	f := &file{version: 3, algorithm: alg, encryption: "none", comment: comment, public: public}
	encrypted := len(passphrase) > 0
	if encrypted {
		f.encryption = "aes256-cbc"
		f.kdf = "Argon2id"
		f.argonMem, f.argonPass, f.argonPar = writeArgonMemory, writeArgonPasses, writeArgonParallelism
		f.argonSalt = make([]byte, 16)
		if _, err := rand.Read(f.argonSalt); err != nil {
			return nil, fmt.Errorf("ppk: salt: %w", err)
		}
		// Pad to the cipher's block size. The padding is covered by the MAC,
		// so any bytes do; PuTTY uses random ones.
		if rem := len(private) % aes.BlockSize; rem != 0 {
			pad := make([]byte, aes.BlockSize-rem)
			if _, err := rand.Read(pad); err != nil {
				return nil, fmt.Errorf("ppk: padding: %w", err)
			}
			private = append(private, pad...)
		}
	} else {
		passphrase = nil
	}

	var cipherKey, iv, macKey []byte
	if encrypted {
		out := argon2.IDKey(passphrase, f.argonSalt, f.argonPass, f.argonMem, f.argonPar, 80)
		defer securemem.Free(out)
		cipherKey, iv, macKey = out[:32], out[32:48], out[48:]
	} else {
		macKey = []byte{}
	}
	mac := f.macOver(macKey, private)

	stored := private
	if encrypted {
		block, err := aes.NewCipher(cipherKey)
		if err != nil {
			return nil, fmt.Errorf("ppk: %w", err)
		}
		stored = make([]byte, len(private))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(stored, private)
		securemem.Wipe(block)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s3: %s\n", Magic, alg)
	fmt.Fprintf(&b, "Encryption: %s\n", f.encryption)
	fmt.Fprintf(&b, "Comment: %s\n", comment)
	writeLines(&b, "Public-Lines", public)
	if encrypted {
		fmt.Fprintf(&b, "Key-Derivation: %s\n", f.kdf)
		fmt.Fprintf(&b, "Argon2-Memory: %d\n", f.argonMem)
		fmt.Fprintf(&b, "Argon2-Passes: %d\n", f.argonPass)
		fmt.Fprintf(&b, "Argon2-Parallelism: %d\n", f.argonPar)
		fmt.Fprintf(&b, "Argon2-Salt: %s\n", hex.EncodeToString(f.argonSalt))
	}
	writeLines(&b, "Private-Lines", stored)
	fmt.Fprintf(&b, "Private-MAC: %s\n", hex.EncodeToString(mac))
	return []byte(b.String()), nil
}

// writeLines writes data as base64 in 64-column lines under its count header.
func writeLines(b *strings.Builder, header string, data []byte) {
	enc := base64.StdEncoding.EncodeToString(data)
	n := (len(enc) + 63) / 64
	fmt.Fprintf(b, "%s: %d\n", header, n)
	for i := 0; i < len(enc); i += 64 {
		end := min(i+64, len(enc))
		b.WriteString(enc[i:end])
		b.WriteByte('\n')
	}
}

// privateBlob is the private half of key as PuTTY lays it out.
func privateBlob(key any) ([]byte, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 {
			return nil, fmt.Errorf("ppk: multi-prime RSA keys are not supported")
		}
		iqmp := k.Precomputed.Qinv
		if iqmp == nil {
			iqmp = new(big.Int).ModInverse(k.Primes[1], k.Primes[0])
		}
		return ssh.Marshal(struct {
			D, P, Q, Iqmp *big.Int
		}{k.D, k.Primes[0], k.Primes[1], iqmp}), nil
	case *ecdsa.PrivateKey:
		return ssh.Marshal(struct{ D *big.Int }{k.D}), nil
	case ed25519.PrivateKey:
		// The seed, as a little-endian integer without high zero bytes.
		seed := append([]byte(nil), k.Seed()...)
		n := len(seed)
		for n > 0 && seed[n-1] == 0 {
			n--
		}
		out := ssh.Marshal(struct{ Seed []byte }{seed[:n]})
		clear(seed)
		return out, nil
	}
	return nil, fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, key)
}
