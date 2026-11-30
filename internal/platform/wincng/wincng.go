// Package wincng reads the keys the Windows OpenSSH agent service
// (ssh-agent, "OpenSSH Authentication Agent") keeps, so they can be imported
// into sshush.
//
// That agent stores each key under HKCU\Software\OpenSSH\agent\keys\<fingerprint>
// (see contrib/win32/win32compat/ssh-agent/keyagent-request.c in
// PowerShell/openssh-portable):
//
//   - the default value (REG_BINARY) is the private key as ssh-add sent it,
//     in the agent protocol's key format (the bytes sshkey_private_deserialize
//     reads, without the comment), protected with CryptProtectData under the
//     user's account, with no entropy and no flags;
//   - "pub" (REG_BINARY) is the public key in SSH wire format;
//   - "comment" (REG_BINARY) is the comment, in plain bytes;
//   - "type" (REG_DWORD) is OpenSSH's internal key type number.
//
// The service sets the key's access list to SYSTEM and Administrators only,
// so reading it needs an elevated process; DPAPI then needs that process to
// run as the same user that added the keys. sshush never writes to the store.
package wincng

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"strings"

	ssh "golang.org/x/crypto/ssh"
)

// StorePath is where the Windows agent keeps its keys, under HKEY_CURRENT_USER.
const StorePath = `Software\OpenSSH\agent\keys`

var (
	// ErrUnsupported means this platform has no Windows agent store.
	ErrUnsupported = errors.New("wincng: the Windows ssh-agent store exists only on Windows")
	// ErrAccessDenied means the store exists but this process may not read it:
	// the service lets only Administrators and SYSTEM in.
	ErrAccessDenied = errors.New("wincng: access to the Windows ssh-agent store was denied; run this from an elevated (Administrator) terminal, as the same user")
)

// Key is one key read from the store.
type Key struct {
	// Name is the registry subkey: the agent's fingerprint for the key.
	Name string
	// Comment is the comment ssh-add gave the key.
	Comment string
	// PublicKey is the stored public key.
	PublicKey ssh.PublicKey
	// PrivateKey is the decrypted key: *rsa.PrivateKey, *ecdsa.PrivateKey or
	// ed25519.PrivateKey. It is nil when Err is set.
	PrivateKey any
	// Err says why this key could not be read; the others may still be.
	Err error
}

// ParsePrivateBlob parses a decrypted store blob: a private key in the agent
// protocol's format (key type, then its fields). Bytes after the key, such as
// a comment, are ignored.
func ParsePrivateBlob(blob []byte) (any, error) {
	var head struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &head); err != nil {
		return nil, fmt.Errorf("wincng: parse key: %w", err)
	}
	switch head.Type {
	case ssh.KeyAlgoED25519:
		var k struct {
			Pub  []byte
			Priv []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(head.Rest, &k); err != nil {
			return nil, fmt.Errorf("wincng: parse Ed25519 key: %w", err)
		}
		if len(k.Priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("wincng: Ed25519 key is %d bytes, want %d", len(k.Priv), ed25519.PrivateKeySize)
		}
		return ed25519.PrivateKey(append([]byte(nil), k.Priv...)), nil
	case ssh.KeyAlgoRSA:
		var k struct {
			N, E, D, Iqmp, P, Q *big.Int
			Rest                []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(head.Rest, &k); err != nil {
			return nil, fmt.Errorf("wincng: parse RSA key: %w", err)
		}
		if !k.E.IsInt64() || k.E.Int64() > 1<<31-1 {
			return nil, errors.New("wincng: RSA public exponent too large")
		}
		priv := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: k.N, E: int(k.E.Int64())},
			D:         k.D,
			Primes:    []*big.Int{k.P, k.Q},
		}
		if err := priv.Validate(); err != nil {
			return nil, fmt.Errorf("wincng: RSA key: %w", err)
		}
		priv.Precompute()
		return priv, nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		var k struct {
			Curve string
			Q     []byte
			D     *big.Int
			Rest  []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(head.Rest, &k); err != nil {
			return nil, fmt.Errorf("wincng: parse ECDSA key: %w", err)
		}
		var curve elliptic.Curve
		switch head.Type {
		case ssh.KeyAlgoECDSA256:
			curve = elliptic.P256()
		case ssh.KeyAlgoECDSA384:
			curve = elliptic.P384()
		default:
			curve = elliptic.P521()
		}
		x, y := elliptic.Unmarshal(curve, k.Q) //nolint:staticcheck // the wire form is the uncompressed point
		if x == nil {
			return nil, errors.New("wincng: bad ECDSA public point")
		}
		return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: k.D}, nil
	case ssh.KeyAlgoDSA:
		return nil, errors.New("wincng: DSA keys are insecure and not supported")
	}
	if strings.Contains(head.Type, "-cert-") {
		return nil, fmt.Errorf("wincng: certificates (%s) are not imported; import the key and its certificate file instead", head.Type)
	}
	return nil, fmt.Errorf("wincng: unsupported key type %q", head.Type)
}

// checkMatches reports an error unless priv is the private half of pub.
func checkMatches(priv any, pub ssh.PublicKey) error {
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return fmt.Errorf("wincng: %w", err)
	}
	if pub != nil && string(signer.PublicKey().Marshal()) != string(pub.Marshal()) {
		return errors.New("wincng: stored private key does not match the stored public key")
	}
	return nil
}
