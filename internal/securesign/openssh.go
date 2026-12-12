package securesign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
)

// Private is a private key read for keeping: its public key, its comment and
// the private key in the encoding the vault keeps, in secure memory.
type Private struct {
	Public  ssh.PublicKey
	Comment string
	// Encoded is an Ed25519 key's seed, or an RSA or ECDSA key as PKCS#8:
	// in secure memory, for the caller to free.
	Encoded []byte
}

// ErrNotHandled is ReadPEM's answer for a file it does not read: one that is
// encrypted, in another format, or for another kind of key.
var ErrNotHandled = errors.New("securesign: not an unencrypted OpenSSH Ed25519, RSA or ECDSA key")

const (
	pemBegin = "-----BEGIN OPENSSH PRIVATE KEY-----"
	pemEnd   = "-----END OPENSSH PRIVATE KEY-----"
	magic    = "openssh-key-v1\x00"
)

// ReadPEM reads an unencrypted OpenSSH private key file without leaving a
// copy of its private key anywhere but in what it returns: pem.Decode and
// ssh.ParseRawPrivateKey decode into buffers of their own and leave them.
// Anything else is ErrNotHandled, for the caller to read some other way.
func ReadPEM(data []byte) (*Private, error) {
	start := bytes.Index(data, []byte(pemBegin))
	if start < 0 {
		return nil, ErrNotHandled
	}
	body := data[start+len(pemBegin):]
	end := bytes.Index(body, []byte(pemEnd))
	if end < 0 {
		return nil, ErrNotHandled
	}
	body = body[:end]
	if bytes.IndexByte(body, ':') >= 0 { // PEM headers: not OpenSSH's
		return nil, ErrNotHandled
	}
	// Decode skips line breaks; spaces and tabs it would not.
	body = bytes.TrimSpace(body)
	raw := securemem.New(base64.StdEncoding.DecodedLen(len(body)))
	defer securemem.Free(raw)
	n, err := base64.StdEncoding.Decode(raw, body)
	if err != nil {
		return nil, ErrNotHandled
	}
	return readKeyV1(raw[:n])
}

// reader reads SSH wire format in place: what it returns slices its input.
type reader struct {
	b  []byte
	ok bool
}

func (r *reader) uint32() uint32 {
	if !r.ok || len(r.b) < 4 {
		r.ok = false
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) string() []byte {
	n := r.uint32()
	if !r.ok || uint64(n) > uint64(len(r.b)) {
		r.ok = false
		return nil
	}
	s := r.b[:n:n]
	r.b = r.b[n:]
	return s
}

// mpint is a non-negative mpint's magnitude.
func (r *reader) mpint() []byte {
	s := r.string()
	if len(s) > 0 && s[0]&0x80 != 0 {
		r.ok = false
	}
	for len(s) > 0 && s[0] == 0 {
		s = s[1:]
	}
	return s
}

func readKeyV1(raw []byte) (*Private, error) {
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, ErrNotHandled
	}
	r := reader{b: raw[len(magic):], ok: true}
	cipher, kdf := r.string(), r.string()
	r.string() // KDF options
	count := r.uint32()
	pubBlob := r.string()
	priv := r.string()
	if !r.ok || string(cipher) != "none" || string(kdf) != "none" || count != 1 {
		return nil, ErrNotHandled
	}
	pub, err := ssh.ParsePublicKey(bytes.Clone(pubBlob))
	if err != nil {
		return nil, ErrNotHandled
	}
	p := reader{b: priv, ok: true}
	check1, check2 := p.uint32(), p.uint32() // the same where it is not encrypted
	if check1 != check2 || !p.ok {
		return nil, errors.New("securesign: malformed private key")
	}
	keyType := p.string()
	if !p.ok || string(keyType) != pub.Type() {
		return nil, ErrNotHandled
	}
	out := &Private{Public: pub}
	switch pub.Type() {
	case ssh.KeyAlgoED25519:
		p.string() // the public key
		k := p.string()
		if p.ok && len(k) != ed25519.PrivateKeySize {
			p.ok = false
		}
		if p.ok {
			out.Encoded = securemem.New(ed25519.SeedSize)
			copy(out.Encoded, k[:ed25519.SeedSize])
			if !bytes.Equal(k[ed25519.SeedSize:], publicBytes(pub)) {
				securemem.Free(out.Encoded)
				return nil, errors.New("securesign: Ed25519 key does not match its public key")
			}
		}
	case ssh.KeyAlgoRSA:
		var k RSAParts
		k.N, k.E, k.D, k.Qinv, k.P, k.Q = p.mpint(), p.mpint(), p.mpint(), p.mpint(), p.mpint(), p.mpint()
		if p.ok && !matchesRSA(pub, k) {
			return nil, errors.New("securesign: RSA key does not match its public key")
		}
		if p.ok {
			if out.Encoded, err = MarshalRSA(k); err != nil {
				return nil, err
			}
		}
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		curves := map[string]elliptic.Curve{"nistp256": elliptic.P256(), "nistp384": elliptic.P384(), "nistp521": elliptic.P521()}
		curve := curves[string(p.string())]
		point, d := p.string(), p.mpint()
		if p.ok && curve == nil {
			return nil, ErrNotHandled
		}
		if p.ok && !matchesEC(pub, point) {
			return nil, errors.New("securesign: ECDSA key does not match its public key")
		}
		if p.ok {
			if out.Encoded, err = MarshalEC(ECParts{Curve: curve, D: d, Point: point}); err != nil {
				return nil, err
			}
		}
	default:
		return nil, ErrNotHandled
	}
	comment := p.string()
	if !p.ok {
		securemem.Free(out.Encoded)
		return nil, errors.New("securesign: malformed private key")
	}
	out.Comment = string(comment)
	return out, nil
}

// matchesRSA is whether k's public numbers are pub's.
func matchesRSA(pub ssh.PublicKey, k RSAParts) bool {
	c, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	r, ok := c.CryptoPublicKey().(*rsa.PublicKey)
	return ok && bytes.Equal(r.N.Bytes(), k.N) && bytes.Equal(big.NewInt(int64(r.E)).Bytes(), k.E)
}

// matchesEC is whether point is pub's.
func matchesEC(pub ssh.PublicKey, point []byte) bool {
	c, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	e, ok := c.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	//nolint:staticcheck // public
	return bytes.Equal(elliptic.Marshal(e.Curve, e.X, e.Y), point)
}

// publicBytes is an Ed25519 public key's 32 bytes.
func publicBytes(pub ssh.PublicKey) []byte {
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		if k, ok := c.CryptoPublicKey().(ed25519.PublicKey); ok {
			return k
		}
	}
	return nil
}
