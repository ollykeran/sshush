// Package keyimport brings keys from other agents into sshush: from the
// Windows OpenSSH agent's store (see package wincng), and from the .ppk files
// PuTTY and Pageant use. The CLI's 'sshush import' and the tray share it.
package keyimport

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/secfile"
	"github.com/ollykeran/sshush/internal/vault"
	ssh "golang.org/x/crypto/ssh"
)

// Imported is one key brought in, and where it went.
type Imported struct {
	Fingerprint string
	Comment     string
	// Where is a vault, a file path, or the agent.
	Where string
}

// ToVault stores raw in the vault behind s with autoload on. source names
// where it came from, for the vault's record ("" for none).
func ToVault(s *agent.Session, raw any, comment, source string) (Imported, error) {
	block, err := hw.MarshalPrivateKey(raw, comment)
	if err != nil {
		return Imported{}, fmt.Errorf("marshal key: %w", err)
	}
	defer clear(block.Bytes)
	plain := pem.EncodeToMemory(block)
	defer clear(plain)
	if err := vault.AddPrivateKeyPEM(s, plain, source, true); err != nil {
		return Imported{}, err
	}
	return Imported{Fingerprint: fingerprint(raw), Comment: comment, Where: "vault"}, nil
}

// ToFile writes raw as an OpenSSH private key in dir, readable only by the
// current user, with a .pub beside it. A non-empty passphrase encrypts it.
// The file is named after the comment (or the key type), and never replaces
// an existing file.
func ToFile(dir string, raw any, comment string, passphrase []byte) (Imported, error) {
	if err := secfile.MkdirAll(dir); err != nil {
		return Imported{}, fmt.Errorf("create %s: %w", dir, err)
	}
	signer, err := hw.NewSigner(raw)
	if err != nil {
		return Imported{}, err
	}
	var block *pem.Block
	if len(passphrase) > 0 {
		block, err = hw.MarshalPrivateKeyWithPassphrase(raw, comment, passphrase)
	} else {
		block, err = hw.MarshalPrivateKey(raw, comment)
	}
	if err != nil {
		return Imported{}, fmt.Errorf("marshal key: %w", err)
	}
	data := pem.EncodeToMemory(block)
	clear(block.Bytes)
	defer clear(data)

	base := FileName(comment, signer.PublicKey().Type())
	for i := 0; ; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i+1)
		}
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path + ".pub"); err == nil {
			continue
		}
		err := secfile.WriteNewFile(path, data)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return Imported{}, fmt.Errorf("write %s: %w", path, err)
		}
		if err := os.WriteFile(path+".pub", []byte(keys.FormatPublicKey(signer, comment)), 0o644); err != nil {
			return Imported{}, fmt.Errorf("write %s.pub: %w", path, err)
		}
		return Imported{Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), Comment: comment, Where: path}, nil
	}
}

// FileName is a file name for a key with comment and SSH key type: the
// comment with anything awkward in a file name replaced, else id_<type>.
func FileName(comment, keyType string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(comment) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == '@' || r == ' ':
			b.WriteRune('_')
		}
	}
	name := strings.Trim(b.String(), "._")
	if name == "" || len(name) > 64 {
		short := map[string]string{
			ssh.KeyAlgoED25519:  "ed25519",
			ssh.KeyAlgoRSA:      "rsa",
			ssh.KeyAlgoECDSA256: "ecdsa",
			ssh.KeyAlgoECDSA384: "ecdsa",
			ssh.KeyAlgoECDSA521: "ecdsa",

			ssh.KeyAlgoSKED25519:  "ed25519_sk",
			ssh.KeyAlgoSKECDSA256: "ecdsa_sk",
		}[keyType]
		if short == "" {
			short = "key"
		}
		return "id_" + short
	}
	return name
}

func fingerprint(raw any) string {
	s, err := hw.NewSigner(raw)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(s.PublicKey())
}
