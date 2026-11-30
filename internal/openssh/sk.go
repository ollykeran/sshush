package openssh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"

	ssh "golang.org/x/crypto/ssh"
)

// HardwareRefType is the PEM type of a file that stands for a key in a TPM;
// see package hw.
const HardwareRefType = "SSHUSH HARDWARE KEY"

// IsHardwareRef reports whether data is such a file.
func IsHardwareRef(data []byte) bool {
	block, _ := pem.Decode(data)
	return block != nil && block.Type == HardwareRefType
}

// Flags of an [SKKey].
const (
	SKFlagTouch    = 0x01 // the user must touch the security key
	SKFlagVerify   = 0x04 // and give its PIN, or a fingerprint
	SKFlagResident = 0x20 // the security key itself remembers the key
)

// ErrNotSKKey reports a private key that is not a security key's.
var ErrNotSKKey = errors.New("openssh: not a security key's private key file")

// SKKey is what an ed25519-sk or ecdsa-sk private key file holds. None of it
// signs without the security key that made it.
type SKKey struct {
	Public      ssh.PublicKey
	Application string // "ssh:", or with something after it
	Flags       byte
	Handle      []byte
	Reserved    []byte
}

// IsSKType reports whether t is the type of a security key's public key.
func IsSKType(t string) bool { return t == ssh.KeyAlgoSKED25519 || t == ssh.KeyAlgoSKECDSA256 }

// IsSKFile reports whether data is a security key's private key file.
func IsSKFile(data []byte) bool {
	blob, _, err := PublicKeyBlob(data)
	if err != nil {
		return false
	}
	pub, err := ssh.ParsePublicKey(blob)
	return err == nil && IsSKType(pub.Type())
}

// The parts of the public keys.
type (
	skEd25519 struct {
		Type  string
		Point []byte
		App   string
	}
	skECDSA struct {
		Type  string
		Curve string
		Point []byte
		App   string
	}
)

func publicParts(pub ssh.PublicKey) (p skECDSA, err error) {
	switch blob := pub.Marshal(); pub.Type() {
	case ssh.KeyAlgoSKED25519:
		var w skEd25519
		err = ssh.Unmarshal(blob, &w)
		p = skECDSA{Type: w.Type, Point: w.Point, App: w.App}
	case ssh.KeyAlgoSKECDSA256:
		err = ssh.Unmarshal(blob, &p)
	default:
		err = ErrNotSKKey
	}
	return p, err
}

// SKPublicKey is the public key of type keyType with this point, for
// application.
func SKPublicKey(keyType string, point []byte, application string) (ssh.PublicKey, error) {
	switch keyType {
	case ssh.KeyAlgoSKED25519:
		return ssh.ParsePublicKey(ssh.Marshal(skEd25519{keyType, point, application}))
	case ssh.KeyAlgoSKECDSA256:
		return ssh.ParsePublicKey(ssh.Marshal(skECDSA{keyType, "nistp256", point, application}))
	}
	return nil, ErrNotSKKey
}

type skTail struct {
	Application string
	Flags       byte
	Handle      []byte
	Reserved    []byte
	Rest        []byte `ssh:"rest"`
}

// MarshalFields is k as a private key file and the agent protocol have it:
// its type, the public key, and the rest.
func (k *SKKey) MarshalFields() ([]byte, error) {
	p, err := publicParts(k.Public)
	if err != nil {
		return nil, err
	}
	out := ssh.Marshal(struct{ S string }{p.Type})
	if p.Curve != "" {
		out = append(out, ssh.Marshal(struct{ S string }{p.Curve})...)
	}
	out = append(out, ssh.Marshal(struct{ B []byte }{p.Point})...)
	return append(out, ssh.Marshal(skTail{Application: k.Application, Flags: k.Flags, Handle: k.Handle, Reserved: k.Reserved})...), nil
}

// ParseSKFields reads what MarshalFields makes, and returns what follows it.
func ParseSKFields(data []byte) (*SKKey, []byte, error) {
	var head struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &head) != nil {
		return nil, nil, ErrNotSKKey
	}
	return parseSKBody(head.Type, head.Rest)
}

func parseSKBody(keyType string, body []byte) (*SKKey, []byte, error) {
	if !IsSKType(keyType) {
		return nil, nil, ErrNotSKKey
	}
	if keyType == ssh.KeyAlgoSKECDSA256 {
		var c struct {
			Curve string
			Rest  []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(body, &c) != nil || c.Curve != "nistp256" {
			return nil, nil, ErrNotSKKey
		}
		body = c.Rest
	}
	var pt struct {
		Point []byte
		Rest  []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(body, &pt) != nil {
		return nil, nil, ErrNotSKKey
	}
	k, rest, err := parseSKTail(pt.Rest)
	if err != nil {
		return nil, nil, err
	}
	if k.Public, err = SKPublicKey(keyType, pt.Point, k.Application); err != nil {
		return nil, nil, ErrNotSKKey
	}
	return k, rest, nil
}

func parseSKTail(data []byte) (*SKKey, []byte, error) {
	var t skTail
	if ssh.Unmarshal(data, &t) != nil || len(t.Handle) == 0 {
		return nil, nil, ErrNotSKKey
	}
	return &SKKey{Application: t.Application, Flags: t.Flags, Handle: t.Handle, Reserved: t.Reserved}, t.Rest, nil
}

// ParseSKCertFields reads a security key with its certificate as the agent
// protocol has them, and returns what follows.
func ParseSKCertFields(data []byte) (*SKKey, *ssh.Certificate, []byte, error) {
	var head struct {
		Type string
		Cert []byte
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &head) != nil {
		return nil, nil, nil, ErrNotSKKey
	}
	pub, err := ssh.ParsePublicKey(head.Cert)
	if err != nil {
		return nil, nil, nil, ErrNotSKKey
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.Type() != head.Type || !IsSKType(cert.Key.Type()) {
		return nil, nil, nil, ErrNotSKKey
	}
	// OpenSSH repeats an Ed25519 key's public key here, and not an ECDSA one's.
	if cert.Key.Type() == ssh.KeyAlgoSKED25519 {
		k, rest, err := parseSKBody(cert.Key.Type(), head.Rest)
		if err != nil || !bytes.Equal(k.Public.Marshal(), cert.Key.Marshal()) {
			return nil, nil, nil, ErrNotSKKey
		}
		return k, cert, rest, nil
	}
	k, rest, err := parseSKTail(head.Rest)
	if err != nil {
		return nil, nil, nil, err
	}
	k.Public = cert.Key
	if p, err := publicParts(k.Public); err != nil || p.App != k.Application {
		return nil, nil, nil, ErrNotSKKey
	}
	return k, cert, rest, nil
}

type outerKey struct {
	Cipher  string
	KDF     string
	Opts    string
	NumKeys uint32
	Public  []byte
	Private []byte
}

type kdfOpts struct {
	Salt   []byte
	Rounds uint32
}

// ParseSKFile reads a security key's private key file. An encrypted one needs
// its passphrase: with none it reports [ErrEncryptedPrivateKey], and with a
// wrong one x509.IncorrectPasswordError, as crypto/ssh does.
func ParseSKFile(data, passphrase []byte) (*SKKey, string, error) {
	if !IsSKFile(data) {
		return nil, "", ErrNotSKKey
	}
	block, _ := pem.Decode(data)
	var o outerKey
	if err := ssh.Unmarshal(block.Bytes[len(openssh_auth_magic):], &o); err != nil {
		return nil, "", ErrNotSKKey
	}
	plain, bad := o.Private, error(ErrNotSKKey)
	if o.Cipher != "none" {
		if len(passphrase) == 0 {
			return nil, "", ErrEncryptedPrivateKey
		}
		var opts kdfOpts
		if o.KDF != "bcrypt" || ssh.Unmarshal([]byte(o.Opts), &opts) != nil || opts.Rounds > 10_000 {
			return nil, "", fmt.Errorf("openssh: key derivation %q is not supported", o.KDF)
		}
		var err error
		if plain, err = cryptSK(o.Cipher, passphrase, opts, plain, false); err != nil {
			return nil, "", err
		}
		bad = x509.IncorrectPasswordError
	}
	var in struct {
		Check1, Check2 uint32
		Rest           []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(plain, &in) != nil || in.Check1 != in.Check2 {
		return nil, "", bad
	}
	k, rest, err := ParseSKFields(in.Rest)
	if err != nil {
		return nil, "", err
	}
	var c struct {
		Comment string
		Pad     []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(rest, &c) != nil || !bytes.Equal(k.Public.Marshal(), o.Public) {
		return nil, "", ErrNotSKKey
	}
	return k, c.Comment, nil
}

func cryptSK(name string, passphrase []byte, opts kdfOpts, data []byte, encrypt bool) ([]byte, error) {
	if name != "aes256-ctr" && name != "aes256-cbc" {
		return nil, fmt.Errorf("openssh: cipher %q is not supported", name)
	}
	keyIV, err := bcryptPBKDF(passphrase, opts.Salt, int(opts.Rounds), 48)
	if err != nil {
		return nil, err
	}
	defer clear(keyIV)
	c, err := aes.NewCipher(keyIV[:32])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	switch {
	case name == "aes256-ctr":
		cipher.NewCTR(c, keyIV[32:]).XORKeyStream(out, data)
	case encrypt || len(data)%aes.BlockSize != 0:
		return nil, fmt.Errorf("openssh: cipher %q cannot be used here", name)
	default:
		cipher.NewCBCDecrypter(c, keyIV[32:]).CryptBlocks(out, data)
	}
	return out, nil
}

// MarshalSKFile is the private key file of k, as ssh-keygen writes it,
// encrypted unless passphrase is empty.
func MarshalSKFile(k *SKKey, comment string, passphrase []byte) (*pem.Block, error) {
	fields, err := k.MarshalFields()
	if err != nil {
		return nil, err
	}
	in := make([]byte, 4, 8+len(fields))
	if _, err := rand.Read(in); err != nil {
		return nil, err
	}
	in = append(append(in, in...), fields...)
	in = append(in, ssh.Marshal(struct{ S string }{comment})...)
	size := 8
	o := outerKey{Cipher: "none", KDF: "none", NumKeys: 1, Public: k.Public.Marshal()}
	if len(passphrase) > 0 {
		size = aes.BlockSize
	}
	for i := byte(1); len(in)%size != 0; i++ {
		in = append(in, i)
	}
	if len(passphrase) > 0 {
		opts := kdfOpts{Salt: make([]byte, 16), Rounds: 24}
		if _, err := rand.Read(opts.Salt); err != nil {
			return nil, err
		}
		o.Cipher, o.KDF, o.Opts = "aes256-ctr", "bcrypt", string(ssh.Marshal(opts))
		if in, err = cryptSK(o.Cipher, passphrase, opts, in, true); err != nil {
			return nil, err
		}
	}
	o.Private = in
	return &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte(openssh_auth_magic), ssh.Marshal(o)...)}, nil
}

// SKSignature is a signature by a security key.
func SKSignature(keyType string, blob []byte, flags byte, counter uint32) *ssh.Signature {
	return &ssh.Signature{Format: keyType, Blob: blob, Rest: binary.BigEndian.AppendUint32([]byte{flags}, counter)}
}
