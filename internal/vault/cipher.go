package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/ollykeran/sshush/internal/kdf"
	"github.com/ollykeran/sshush/internal/securemem"
)

const (
	gcmIVSize = 12
)

// encryptBlob encrypts plain with AES-256-GCM using masterKey. A random IV is
// prepended to the returned ciphertext (iv + ciphertext + tag).
func encryptBlob(masterKey, plain []byte) ([]byte, error) {
	iv := make([]byte, gcmIVSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("vault: generate IV: %w", err)
	}
	var ciphertext []byte
	err := withGCM(masterKey, func(aead cipher.AEAD) error {
		ciphertext = aead.Seal(iv, iv, plain, nil)
		return nil
	})
	return ciphertext, err
}

// decryptBlob decrypts ciphertext (iv + ciphertext + tag) with masterKey.
func decryptBlob(masterKey, ciphertext []byte) ([]byte, error) {
	return decryptBlobInto(nil, masterKey, ciphertext)
}

// decryptBlobSecure is decryptBlob into memory for securemem.Free to release.
func decryptBlobSecure(masterKey, ciphertext []byte) ([]byte, error) {
	buf := securemem.New(len(ciphertext))
	plain, err := decryptBlobInto(buf[:0], masterKey, ciphertext)
	if err != nil || len(plain) == 0 { // nothing to free it by
		securemem.Free(buf)
		return nil, err
	}
	return plain, nil
}

// decryptBlobInto is decryptBlob, appending to dst.
func decryptBlobInto(dst, masterKey, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < gcmIVSize {
		return nil, errors.New("vault: ciphertext too short")
	}
	var plain []byte
	err := withGCM(masterKey, func(aead cipher.AEAD) error {
		iv, ct := ciphertext[:gcmIVSize], ciphertext[gcmIVSize:]
		var err error
		if plain, err = aead.Open(dst, iv, ct, nil); err != nil {
			return fmt.Errorf("vault: decrypt: %w", err)
		}
		return nil
	})
	return plain, err
}

// withGCM calls f with AES-256-GCM under masterKey, then zeroes the expanded
// key: the AES block and the GCM state, which hold the master key's round
// keys, would otherwise stay on the heap long after. It runs in securemem.Do,
// so the stack it used is zeroed too.
func withGCM(masterKey []byte, f func(cipher.AEAD) error) error {
	if len(masterKey) != kdf.KeyLen {
		return errors.New("vault: master key must be 32 bytes")
	}
	var err error
	securemem.Do(func() {
		var block cipher.Block
		if block, err = aes.NewCipher(masterKey); err != nil {
			err = fmt.Errorf("vault: create AES cipher: %w", err)
			return
		}
		defer securemem.Wipe(block)
		var aead cipher.AEAD
		if aead, err = cipher.NewGCM(block); err != nil {
			err = fmt.Errorf("vault: create GCM: %w", err)
			return
		}
		defer securemem.Wipe(aead)
		err = f(aead)
	})
	return err
}

// wipe zeroes b, and frees it if it is from securemem (as kdf.DeriveKey's keys
// are). Call before discarding sensitive slices.
func wipe(b []byte) { securemem.Free(b) }

const canaryPlaintext = "SSHUSH_VALID"

var (
	errNotImplemented  = errors.New("vault: not implemented")
	errLocked          = errors.New("vault: vault is locked")
	errWrongPassphrase = errors.New("vault: wrong passphrase")
	errKeyNotFound     = errors.New("vault: key not found")
	errNoRecovery      = errors.New("vault: no recovery phrase enabled")

	// errAgentLocked and errAgentNotLocked match OpenSSH / golang.org/x/crypto
	// keyring strings so callers see consistent messages for lock/unlock state.
	errAgentLocked    = errors.New("agent: locked")
	errAgentNotLocked = errors.New("agent: not locked")
)
