package keys

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/secfile"
)

// SavePair writes the private key, readable only by the current user, and the
// public key (.pub) to the specified directory.
func SavePair(dir, filename string, privPEM, pubAuth []byte) error {
	if err := secfile.MkdirAll(dir); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}

	privPath := filepath.Join(dir, filename)
	if err := secfile.WriteFile(privPath, privPEM); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}

	pubPath := privPath + ".pub"
	if err := os.WriteFile(pubPath, pubAuth, 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}

	return nil
}

// ErrNotEditable reports a key file whose comment sshush will not rewrite in
// place: it is not an unencrypted OpenSSH key, so rewriting it would change
// its format or drop its passphrase.
var ErrNotEditable = errors.New("only an unencrypted OpenSSH key file can have its comment changed in place " +
	"(for an encrypted one use 'ssh-keygen -c -f FILE', for a .ppk PuTTYgen)")

// checkEditable refuses to overwrite path unless it is missing or an
// unencrypted OpenSSH private key.
func checkEditable(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(data)
	if hw.IsRef(data) {
		return nil
	}
	if pemFormat(data) != FormatOpenSSH {
		return ErrNotEditable
	}
	if _, encrypted, err := openssh.PublicKeyBlob(data); err != nil || encrypted {
		return ErrNotEditable
	}
	return nil
}

// SaveWithComment writes private key material with an updated comment and
// updates the .pub companion file when it exists. It refuses, with
// [ErrNotEditable], to overwrite a file that is not an unencrypted OpenSSH key.
func SaveWithComment(rawKey interface{}, comment, privPath string) error {
	if err := checkEditable(privPath); err != nil {
		return err
	}
	block, err := hw.MarshalPrivateKey(rawKey, comment)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}

	privPEM := pem.EncodeToMemory(block)
	if err := secfile.WriteFile(privPath, privPEM); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}

	pubPath := privPath + ".pub"
	if _, err := os.Stat(pubPath); err == nil {
		if err := WritePub(rawKey, comment, pubPath); err != nil {
			return err
		}
	}

	return nil
}

// WritePub writes the .pub companion file for rawKey with the given comment.
// Unlike SaveWithComment, it always writes, regardless of whether pubPath already exists.
func WritePub(rawKey interface{}, comment, pubPath string) error {
	signer, err := hw.NewSigner(rawKey)
	if err != nil {
		return fmt.Errorf("create signer: %w", err)
	}
	pubLine := FormatPublicKey(signer, comment)
	if err := os.WriteFile(pubPath, []byte(pubLine), 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}
