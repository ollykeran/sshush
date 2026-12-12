package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securesign"
	"github.com/ollykeran/sshush/internal/style"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// filepathRegistry maps key fingerprints to their original file paths on disk.
// Used by the edit command and other operations that need to locate the source file.
var filepathRegistry sync.Map

// RegisterFilepath records the file path for a key fingerprint.
func RegisterFilepath(fingerprint, path string) {
	filepathRegistry.Store(fingerprint, path)
}

// GetFilepath returns the file path for a key fingerprint, or empty string if not found.
func GetFilepath(fingerprint string) string {
	if v, ok := filepathRegistry.Load(fingerprint); ok {
		return v.(string)
	}
	return ""
}

// ResolveFilepath attempts to find the source file path for a key by fingerprint.
// For non-vault agents, it falls back to reading each path in cfgPaths to match.
// An encrypted file matches too: its public key is read without the passphrase.
func ResolveFilepath(fingerprint string, cfgPaths []string) string {
	if fp := GetFilepath(fingerprint); fp != "" {
		return fp
	}
	for _, path := range cfgPaths {
		info, err := keys.ReadPublic(path)
		if err != nil {
			continue
		}
		if ssh.FingerprintSHA256(info.PublicKey) == fingerprint {
			RegisterFilepath(fingerprint, path)
			return path
		}
	}
	return ""
}

// ParseKeyFromPath reads a private key file and returns the public key,
// comment, and raw private key without adding to any keyring. It does not
// prompt: an encrypted file reports an error matching
// [openssh.ErrEncryptedPrivateKey].
func ParseKeyFromPath(path string) (ssh.PublicKey, string, interface{}, error) {
	return ParseKeyFromPathWithPassphrase(path, nil)
}

// ParseKeyFromPathWithPassphrase is [ParseKeyFromPath] for a file that may be
// protected by a passphrase, which ask supplies (see [keys.PassphraseFunc]).
func ParseKeyFromPathWithPassphrase(path string, ask keys.PassphraseFunc) (ssh.PublicKey, string, interface{}, error) {
	parsed, raw, signer, err := keys.LoadWithPassphrase(path, ask)
	if err != nil {
		return nil, "", nil, err
	}
	return signer.PublicKey(), parsed.Comment, raw, nil
}

// Adder is what keys are added to: an agent, or a [Session].
type Adder interface {
	Add(key sshagent.AddedKey) error
}

// AddKeyFromPath reads a private key from path and adds it to the keyring.
// The fingerprint-to-filepath mapping is registered for later lookup.
func AddKeyFromPath(keyring Adder, path string) error {
	return AddKeyFromPathWithPassphrase(keyring, path, nil)
}

// AddKeyFromPathWithPassphrase is [AddKeyFromPath] for a file that may be
// protected by a passphrase, which ask supplies. The agent only ever sees
// the decrypted key, as with ssh-add, and is given the certificate beside it.
func AddKeyFromPathWithPassphrase(keyring Adder, path string, ask keys.PassphraseFunc) error {
	_, err := addKeyAndCertificate(keyring, path, ask)
	return err
}

// addKeyAndCertificate adds the key file at path and the certificate beside
// it, as ssh-add does. certErr is why there is one that was not added, which
// does not keep the key out.
//
// An agent that keeps its own copy of keys ([KeyCopier]) is given an
// unencrypted OpenSSH file's key as read in secure memory, and any other
// key is zeroed once it has it.
func addKeyAndCertificate(keyring Adder, path string, ask keys.PassphraseFunc) (certErr, err error) {
	c, copies := keyring.(KeyCopier)
	copies = copies && c.CopiesAddedKeys()
	if copies {
		if p, err := readSealable(path); err == nil {
			defer securemem.Free(p.Encoded)
			RegisterFilepath(ssh.FingerprintSHA256(p.Public), path)
			comment := p.Comment
			if comment == "" {
				comment = filepath.Base(path)
			}
			if err := keyring.Add(sshagent.AddedKey{PrivateKey: p, Comment: comment}); err != nil {
				return nil, err
			}
			cert, certErr := CertificateBeside(path, p.Public)
			if cert != nil {
				certErr = keyring.Add(sshagent.AddedKey{PrivateKey: p, Comment: comment, Certificate: cert})
			}
			return certErr, nil
		}
	}
	pubKey, comment, key, err := ParseKeyFromPathWithPassphrase(path, ask)
	if err != nil {
		return nil, err
	}
	if copies {
		defer securemem.WipeKey(key)
	}
	RegisterFilepath(ssh.FingerprintSHA256(pubKey), path)
	if err := keyring.Add(sshagent.AddedKey{PrivateKey: key, Comment: comment}); err != nil {
		return nil, err
	}
	cert, certErr := CertificateBeside(path, pubKey)
	if cert != nil {
		certErr = keyring.Add(sshagent.AddedKey{PrivateKey: key, Comment: comment, Certificate: cert})
	}
	return certErr, nil
}

// readSealable reads an unencrypted OpenSSH key file in secure memory (see
// securesign.ReadPEM). Any other file is an error, to be read some other way.
func readSealable(path string) (*securesign.Private, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > 1<<20 || st.Size() == 0 {
		return nil, securesign.ErrNotHandled
	}
	data := securemem.New(int(st.Size()))
	defer securemem.Free(data)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	return securesign.ReadPEM(data)
}

// Reasons a key file in [agent].key_paths was not loaded, as [PendingKey]
// reports them. Values are wire format for [OpPendingKeys].
const (
	PendingEncrypted  = "encrypted"  // protected by a passphrase; unlock it
	PendingUnreadable = "unreadable" // the file could not be read
	PendingBadFormat  = "bad format" // not a private key sshush can read
)

// What the daemon does at startup with an encrypted file in key_paths, from
// [agent].encrypted_keys.
const (
	// EncryptedPrompt records it as pending, for 'sshush start', the tray or
	// the TUI to ask for its passphrase.
	EncryptedPrompt = "prompt"
	// EncryptedDeferred lists its public key at once and asks for the
	// passphrase on first use, like Pageant's --encrypted.
	EncryptedDeferred = "deferred"
	// EncryptedSkip records it as pending, but nothing prompts for it at
	// startup.
	EncryptedSkip = "skip"
)

// PendingKey is a key file in [agent].key_paths that the agent could not
// load, and why.
type PendingKey struct {
	// Path is the key file.
	Path string
	// Reason is one of the Pending constants.
	Reason string
	// Detail is the error that kept it out, for display.
	Detail string
	// Comment is the key's comment, when its public key could be read.
	Comment string
	// PublicKey is the key's public key, when it could be read without the
	// passphrase; nil otherwise.
	PublicKey ssh.PublicKey
	// Deferred reports that the agent lists the key already, and needs its
	// passphrase only to sign ([EncryptedDeferred]).
	Deferred bool
}

// Fingerprint is the key's SHA256 fingerprint, or "" when its public key is
// not known.
func (p PendingKey) Fingerprint() string {
	if p.PublicKey == nil {
		return ""
	}
	return ssh.FingerprintSHA256(p.PublicKey)
}

// Name is how to refer to the key in messages: its comment, else its file name.
func (p PendingKey) Name() string {
	if p.Comment != "" {
		return p.Comment
	}
	return filepath.Base(p.Path)
}

// LoadKeys reads each path and adds keys to the keyring. Errors for a path are
// written to errOut and skipped; the first fatal error is returned.
func LoadKeys(keyring sshagent.Agent, paths []string, errOut io.Writer) error {
	LoadKeysPending(keyring, paths, EncryptedPrompt, errOut)
	return nil
}

// LoadKeysPending is [LoadKeys] that also returns the files it could not load.
// An encrypted file is pending with its public key when that can be read
// without the passphrase; mode (an Encrypted constant) marks it deferred
// when the agent should list it already. A line for each file it skipped is
// written to errOut.
func LoadKeysPending(keyring sshagent.Agent, paths []string, mode string, errOut io.Writer) []PendingKey {
	var pending []PendingKey
	for _, path := range paths {
		certErr, err := addKeyAndCertificate(keyring, path, nil)
		if err == nil {
			if certErr != nil && errOut != nil {
				fmt.Fprintln(errOut, style.Warn("certificate not loaded: "+certErr.Error()))
			}
			continue
		}
		p := classifyLoadError(path, err)
		if p.Reason == PendingEncrypted && mode == EncryptedDeferred && p.PublicKey != nil {
			p.Deferred = true
			RegisterFilepath(p.Fingerprint(), path)
		}
		pending = append(pending, p)
		if errOut != nil {
			if p.Reason == PendingEncrypted {
				what := "needs its passphrase"
				if p.Deferred {
					what = "is listed, and needs its passphrase on first use"
				}
				fmt.Fprintln(errOut, style.Warn(fmt.Sprintf("%s %s: run 'sshush unlock-key %s'", path, what, p.Name())))
			} else {
				fmt.Fprintln(errOut, style.Err(err.Error()))
			}
		}
	}
	return pending
}

// classifyLoadError turns the error loading path into a PendingKey.
func classifyLoadError(path string, err error) PendingKey {
	p := PendingKey{Path: path, Detail: err.Error()}
	var pathErr *fs.PathError
	switch {
	case errors.Is(err, openssh.ErrEncryptedPrivateKey):
		p.Reason = PendingEncrypted
		p.Detail = openssh.ErrEncryptedPrivateKey.Error()
		if info, perr := keys.ReadPublic(path); perr == nil {
			p.PublicKey = info.PublicKey
			p.Comment = info.Comment
		}
	case errors.As(err, &pathErr):
		p.Reason = PendingUnreadable
	default:
		p.Reason = PendingBadFormat
	}
	return p
}
