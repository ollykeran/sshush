package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/ppk"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securesign"
	ssh "golang.org/x/crypto/ssh"
)

// PassphraseFunc asks for the passphrase of the key file at path. It is
// called again after a passphrase that did not decrypt the file, up to
// [MaxPassphraseAttempts] times; a second call for the same path therefore
// means the last one was wrong. An error from it, such as the user
// cancelling, is returned as is. The loader zeroes the passphrase after use.
type PassphraseFunc func(path string) ([]byte, error)

// MaxPassphraseAttempts is how many passphrases a load tries before giving up
// with [ErrWrongPassphrase].
const MaxPassphraseAttempts = 3

// ErrWrongPassphrase reports that no passphrase given decrypted the key.
var ErrWrongPassphrase = errors.New("incorrect passphrase")

// ErrNoPublicKey reports an encrypted key file whose public key cannot be
// read without its passphrase (a legacy PEM file with no .pub beside it).
var ErrNoPublicKey = errors.New("the public key cannot be read without the passphrase, and there is no .pub file beside it")

// Format names, for [Decoded.Format].
const (
	FormatOpenSSH = "openssh"
	FormatPEM     = "pem"
	FormatPKCS8   = "pkcs8"
	FormatPPK     = "ppk"
	// FormatHardware is a file that stands for a key in a TPM.
	FormatHardware = "hardware"
)

// Decoded is a private key file once read and, if need be, decrypted.
type Decoded struct {
	// Raw is the private key: *rsa.PrivateKey, *ecdsa.PrivateKey or
	// ed25519.PrivateKey (never a pointer to one), or *hw.Key.
	Raw any
	// Signer signs with Raw.
	Signer ssh.Signer
	// Comment is the key's comment. An encrypted OpenSSH or PEM file keeps
	// its comment inside the encrypted part, which crypto/ssh does not
	// return, so for those it is the .pub file's when that holds the same
	// key, else the file name.
	Comment string
	// Encrypted reports whether the file was protected by a passphrase.
	Encrypted bool
	// Format is the file's format: one of the Format constants.
	Format string
}

// Decode reads private key data in any format sshush accepts: OpenSSH,
// PEM (PKCS#1 or SEC 1, encrypted or not), PKCS#8 (encrypted or not) and
// PuTTY's PPK. path is only used to find a .pub companion and to label
// prompts and errors. A passphrase-protected key is decrypted with
// passphrases from ask; with ask nil it reports an error matching
// [openssh.ErrEncryptedPrivateKey].
func Decode(data []byte, path string, ask PassphraseFunc) (*Decoded, error) {
	if ppk.IsPPK(data) {
		return decodePPK(data, path, ask)
	}
	if k, comment, ok, err := hw.Parse(data, nil); ok {
		return decodeHardware(data, path, k, comment, err, ask)
	}
	format := pemFormat(data)
	if format == FormatPKCS8+"-encrypted" {
		return decodeEncryptedPKCS8(data, path, ask)
	}

	raw, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if err == nil {
		d := &Decoded{Raw: normalize(raw), Format: format, Comment: filepath.Base(path)}
		if parsed, perr := openssh.ParsePrivateKeyBlob(data); perr == nil && parsed.Comment != "" {
			d.Comment = parsed.Comment
		}
		return finish(d, path)
	}
	if !errors.As(err, &missing) {
		if format == "" {
			return nil, fmt.Errorf("keys: %s: not a private key file sshush can read (OpenSSH, PEM, PKCS#8 or PuTTY .ppk)", displayName(path))
		}
		return nil, fmt.Errorf("keys: parse %s: %w", displayName(path), err)
	}
	raw, err = withPassphrase(path, ask, func(pass []byte) (any, error) {
		return ssh.ParseRawPrivateKeyWithPassphrase(data, pass)
	})
	if err != nil {
		return nil, err
	}
	d := &Decoded{Raw: normalize(raw), Format: format, Encrypted: true}
	if pub, cmt, ok := pubCompanion(path); ok {
		if s, err := ssh.NewSignerFromKey(d.Raw); err == nil && bytes.Equal(s.PublicKey().Marshal(), pub.Marshal()) {
			d.Comment = cmt
		}
	}
	if d.Comment == "" {
		d.Comment = filepath.Base(path)
	}
	return finish(d, path)
}

// decodeHardware makes of k, or err, as parsed from data without a passphrase,
// what Decode returns.
func decodeHardware(data []byte, path string, k *hw.Key, comment string, err error, ask PassphraseFunc) (*Decoded, error) {
	d := &Decoded{Format: FormatOpenSSH}
	if hw.IsRef(data) {
		d.Format = FormatHardware
	}
	if errors.Is(err, openssh.ErrEncryptedPrivateKey) {
		d.Encrypted = true
		var raw any
		raw, err = withPassphrase(path, ask, func(pass []byte) (any, error) {
			var key *hw.Key
			var err error
			key, comment, _, err = hw.Parse(data, pass)
			return key, err
		})
		k, _ = raw.(*hw.Key)
	} else if err != nil {
		err = fmt.Errorf("keys: %s: %w", displayName(path), err)
	}
	if err != nil {
		return nil, err
	}
	d.Raw, d.Comment = k, comment
	if d.Comment == "" {
		d.Comment = filepath.Base(path)
	}
	return finish(d, path)
}

func decodePPK(data []byte, path string, ask PassphraseFunc) (*Decoded, error) {
	head, err := ppk.ParsePublic(data)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: %w", displayName(path), err)
	}
	var k *ppk.Key
	if !head.Encrypted {
		k, err = ppk.Parse(data, nil)
		if err != nil {
			return nil, fmt.Errorf("keys: %s: %w", displayName(path), err)
		}
	} else {
		var raw any
		raw, err = withPassphrase(path, ask, func(pass []byte) (any, error) {
			key, err := ppk.Parse(data, pass)
			if errors.Is(err, ppk.ErrWrongPassphrase) {
				return nil, x509.IncorrectPasswordError
			}
			return key, err
		})
		if err != nil {
			return nil, err
		}
		k = raw.(*ppk.Key)
	}
	comment := k.Comment
	if comment == "" {
		comment = filepath.Base(path)
	}
	return finish(&Decoded{Raw: normalize(k.PrivateKey), Comment: comment, Encrypted: k.Encrypted, Format: FormatPPK}, path)
}

func decodeEncryptedPKCS8(data []byte, path string, ask PassphraseFunc) (*Decoded, error) {
	block, _ := pem.Decode(data)
	raw, err := withPassphrase(path, ask, func(pass []byte) (any, error) {
		return decryptPKCS8(block.Bytes, pass)
	})
	if err != nil {
		return nil, err
	}
	d := &Decoded{Raw: normalize(raw), Format: FormatPKCS8, Encrypted: true, Comment: filepath.Base(path)}
	if pub, cmt, ok := pubCompanion(path); ok {
		if s, err := ssh.NewSignerFromKey(d.Raw); err == nil && bytes.Equal(s.PublicKey().Marshal(), pub.Marshal()) {
			d.Comment = cmt
		}
	}
	return finish(d, path)
}

// withPassphrase runs decrypt with passphrases from ask until one works, a
// non-passphrase error occurs, or MaxPassphraseAttempts are used up.
func withPassphrase(path string, ask PassphraseFunc, decrypt func([]byte) (any, error)) (any, error) {
	if ask == nil {
		return nil, fmt.Errorf("keys: %s: %w", displayName(path), openssh.ErrEncryptedPrivateKey)
	}
	for attempt := 0; attempt < MaxPassphraseAttempts; attempt++ {
		pass, err := ask(path)
		if err != nil {
			return nil, err
		}
		if len(pass) == 0 {
			// An empty answer decrypts nothing; treat it as a wrong one
			// rather than spend an expensive KDF on it.
			continue
		}
		key, err := decrypt(pass)
		securemem.Free(pass)
		if errors.Is(err, x509.IncorrectPasswordError) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("keys: %s: %w", displayName(path), err)
		}
		return key, nil
	}
	return nil, fmt.Errorf("keys: %s: %w", displayName(path), ErrWrongPassphrase)
}

func finish(d *Decoded, path string) (*Decoded, error) {
	signer, err := hw.NewSigner(d.Raw)
	if err != nil {
		return nil, fmt.Errorf("keys: create signer for %s: %w", displayName(path), err)
	}
	d.Signer = signer
	return d, nil
}

// normalize returns an Ed25519 key by value, the form ssh.MarshalPrivateKey
// and the vault take, whatever form the parser returned.
func normalize(raw any) any {
	if k, ok := raw.(*ed25519.PrivateKey); ok {
		return *k
	}
	return raw
}

// pemFormat names data's PEM format, "" when it is not PEM at all.
func pemFormat(data []byte) string {
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	// Only the type is wanted, and the bytes may be a private key's.
	clear(block.Bytes)
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		return FormatOpenSSH
	case "PRIVATE KEY":
		return FormatPKCS8
	case pemEncryptedPKCS8:
		return FormatPKCS8 + "-encrypted"
	}
	return FormatPEM
}

// pubCompanion reads the .pub file beside path.
func pubCompanion(path string) (ssh.PublicKey, string, bool) {
	if path == "" {
		return nil, "", false
	}
	data, err := os.ReadFile(path + ".pub")
	if err != nil {
		return nil, "", false
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, "", false
	}
	return pub, strings.TrimSpace(comment), true
}

func displayName(path string) string {
	if path == "" {
		return "key"
	}
	return path
}

// LoadWithPassphrase reads the private key file at path, decrypting it with
// passphrases from ask if it is protected by one, and returns its metadata,
// raw key and signer. With ask nil an encrypted file reports an error
// matching [openssh.ErrEncryptedPrivateKey].
func LoadWithPassphrase(path string, ask PassphraseFunc) (*openssh.ParsedKey, any, ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("keys: read key %s: %w", path, err)
	}
	defer clear(data)
	d, err := Decode(data, path, ask)
	if err != nil {
		return nil, nil, nil, err
	}
	pub := d.Signer.PublicKey()
	parsed := &openssh.ParsedKey{
		KeyType:   pub.Type(),
		Comment:   d.Comment,
		PublicKey: pub.Marshal(),
		Filepath:  path,
	}
	return parsed, d.Raw, d.Signer, nil
}

// LoadKeyMaterial reads a key file and returns parsed metadata, raw key, and
// signer. It does not prompt: an encrypted file reports an error matching
// [openssh.ErrEncryptedPrivateKey]. Use [LoadWithPassphrase] to decrypt one.
func LoadKeyMaterial(path string) (*openssh.ParsedKey, any, ssh.Signer, error) {
	return LoadWithPassphrase(path, nil)
}

// PublicInfo is what can be learned about a key file without its passphrase.
type PublicInfo struct {
	PublicKey ssh.PublicKey
	Comment   string
	Encrypted bool
	Format    string
}

// ReadPublic reads the public key of the private key file at path without
// decrypting it: OpenSSH and PPK files carry it in the clear, and for a
// legacy PEM or PKCS#8 file it comes from the .pub beside it. An encrypted
// file whose public key cannot be found reports [ErrNoPublicKey].
func ReadPublic(path string) (*PublicInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("keys: read key %s: %w", path, err)
	}
	defer clear(data)
	if ppk.IsPPK(data) {
		k, err := ppk.ParsePublic(data)
		if err != nil {
			return nil, fmt.Errorf("keys: %s: %w", path, err)
		}
		comment := k.Comment
		if comment == "" {
			comment = filepath.Base(path)
		}
		return &PublicInfo{PublicKey: k.PublicKey, Comment: comment, Encrypted: k.Encrypted, Format: FormatPPK}, nil
	}
	// The agent reads its key files' public keys whenever it looks for the
	// file of a key (ResolveFilepath), so the private key read with it must
	// not be left behind: an unencrypted OpenSSH file's is read in secure
	// memory, and any other's is wiped.
	if p, err := securesign.ReadPEM(data); err == nil {
		securemem.Free(p.Encoded)
		comment := p.Comment
		if comment == "" {
			comment = filepath.Base(path)
		}
		return &PublicInfo{PublicKey: p.Public, Comment: comment, Format: FormatOpenSSH}, nil
	}
	format := pemFormat(data)
	if format == FormatOpenSSH {
		blob, encrypted, err := openssh.PublicKeyBlob(data)
		if err == nil && encrypted {
			pub, err := ssh.ParsePublicKey(blob)
			if err != nil {
				return nil, fmt.Errorf("keys: %s: parse public key: %w", path, err)
			}
			info := &PublicInfo{PublicKey: pub, Comment: filepath.Base(path), Encrypted: true, Format: format}
			if p, cmt, ok := pubCompanion(path); ok && cmt != "" && bytes.Equal(p.Marshal(), blob) {
				info.Comment = cmt
			}
			return info, nil
		}
	}
	d, err := Decode(data, path, nil)
	if err == nil {
		defer securemem.WipeKey(d.Raw)
		return &PublicInfo{PublicKey: d.Signer.PublicKey(), Comment: d.Comment, Format: d.Format}, nil
	}
	if !errors.Is(err, openssh.ErrEncryptedPrivateKey) {
		return nil, err
	}
	pub, cmt, ok := pubCompanion(path)
	if !ok {
		return nil, fmt.Errorf("keys: %s: %w", path, ErrNoPublicKey)
	}
	if cmt == "" {
		cmt = filepath.Base(path)
	}
	if format == FormatPKCS8+"-encrypted" {
		format = FormatPKCS8
	}
	return &PublicInfo{PublicKey: pub, Comment: cmt, Encrypted: true, Format: format}, nil
}
