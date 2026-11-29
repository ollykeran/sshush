package hw

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/openssh"
	ssh "golang.org/x/crypto/ssh"
)

// COSE algorithms.
const (
	AlgES256 = -7
	AlgEdDSA = -8
)

// Flags of authenticator data.
const (
	authTouched  = 0x01
	authVerified = 0x04
	authHasKey   = 0x40
)

// Authenticator makes and uses security keys' credentials, as webauthn.dll
// does.
type Authenticator interface {
	Available() error
	// Make returns the authenticator data of a new credential.
	Make(MakeRequest) ([]byte, error)
	// Assert returns the authenticator data and signature of an assertion over
	// the SHA-256 hash of the request's Message.
	Assert(AssertRequest) (authData, sig []byte, err error)
}

// MakeRequest is what a credential is made with.
type MakeRequest struct {
	Application string
	Alg         int
	User        string
	Challenge   []byte
	Resident    bool
	Verify      bool
	Timeout     time.Duration
}

// AssertRequest asks for an assertion.
type AssertRequest struct {
	Application string
	Handle      []byte
	Message     []byte
	Verify      bool
	Timeout     time.Duration
}

// FIDOOptions say what key to make in a security key.
type FIDOOptions struct {
	Type        string // the SSH key type
	Application string // "" for "ssh:"
	User        string
	Resident    bool
	Verify      bool
}

// CreateFIDO has the user's security key make a key.
func CreateFIDO(o FIDOOptions) (*Key, error) {
	if o.Application == "" {
		o.Application = "ssh:"
	}
	if !strings.HasPrefix(o.Application, "ssh:") || len(o.Application) > 128 || strings.ContainsFunc(o.Application, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("the application must start with \"ssh:\", and have no spaces")
	}
	alg := AlgEdDSA
	switch o.Type {
	case ssh.KeyAlgoSKED25519:
	case ssh.KeyAlgoSKECDSA256:
		alg = AlgES256
	default:
		return nil, fmt.Errorf("a security key makes no %s", o.Type)
	}
	if err := Available(KindFIDO); err != nil {
		return nil, err
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	data, err := current().FIDO.Make(MakeRequest{Application: o.Application, Alg: alg, User: o.User, Challenge: challenge,
		Resident: o.Resident, Verify: o.Verify, Timeout: SignTimeout})
	if err != nil {
		return nil, fmt.Errorf("make a key in the security key: %w", err)
	}
	a, err := parseAuthData(data, o.Application)
	if err != nil {
		return nil, err
	}
	handle, point, err := a.credential(alg)
	if err != nil {
		return nil, err
	}
	pub, err := openssh.SKPublicKey(o.Type, point, o.Application)
	if err != nil {
		return nil, fmt.Errorf("the security key's answer: %w", err)
	}
	k := &openssh.SKKey{Public: pub, Application: o.Application, Flags: openssh.SKFlagTouch, Handle: handle}
	if o.Resident {
		k.Flags |= openssh.SKFlagResident
	}
	if o.Verify {
		k.Flags |= openssh.SKFlagVerify
	}
	return FromSK(k), nil
}

// assert signs data, as OpenSSH's PROTOCOL.u2f has it.
func (k *Key) assert(f Authenticator, data []byte, timeout time.Duration) (*ssh.Signature, error) {
	verify := k.SK.Flags&openssh.SKFlagVerify != 0
	authData, sig, err := f.Assert(AssertRequest{Application: k.SK.Application, Handle: k.SK.Handle, Message: data, Verify: verify, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	a, err := parseAuthData(authData, k.SK.Application)
	if err != nil {
		return nil, err
	}
	// A server would refuse it, and say less about why.
	if k.SK.Flags&openssh.SKFlagTouch != 0 && a.flags&authTouched == 0 {
		return nil, errors.New("the security key was not touched")
	}
	if verify && a.flags&authVerified == 0 {
		return nil, errors.New("the security key did not verify you")
	}
	if k.Public.Type() == ssh.KeyAlgoSKECDSA256 {
		var rs struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(sig, &rs); err != nil || len(rest) > 0 {
			return nil, errors.New("the security key's signature does not parse")
		}
		sig = ssh.Marshal(rs)
	}
	return openssh.SKSignature(k.Public.Type(), sig, a.flags, a.counter), nil
}

// authData is an authenticator's account of what it did.
type authData struct {
	flags   byte
	counter uint32
	rest    []byte
}

func parseAuthData(b []byte, application string) (authData, error) {
	want := sha256.Sum256([]byte(application))
	if len(b) < 37 || string(b[:32]) != string(want[:]) {
		return authData{}, errors.New("the security key's answer is not about this application")
	}
	return authData{b[32], binary.BigEndian.Uint32(b[33:]), b[37:]}, nil
}

// credential is the handle and public key of the credential that was made.
func (a authData) credential(alg int) (handle, point []byte, err error) {
	bad := errors.New("the security key's answer has no public key")
	const aaguid = 16
	if a.flags&authHasKey == 0 || len(a.rest) < aaguid+2 {
		return nil, nil, bad
	}
	n := int(binary.BigEndian.Uint16(a.rest[aaguid:]))
	b := a.rest[aaguid+2:]
	if n == 0 || len(b) < n {
		return nil, nil, bad
	}
	handle = b[:n]
	cose, err := parseCOSE(b[n:])
	if err != nil {
		return nil, nil, err
	}
	x, y := cose.bytes[-2], cose.bytes[-3]
	switch {
	case cose.ints[3] != int64(alg) || len(x) != 32:
		return nil, nil, bad
	case alg == AlgEdDSA && cose.ints[1] == 1 && cose.ints[-1] == 6:
		return handle, x, nil
	case alg == AlgES256 && cose.ints[1] == 2 && cose.ints[-1] == 1 && len(y) == 32:
		return handle, append(append([]byte{4}, x...), y...), nil
	}
	return nil, nil, bad
}

// coseKey is a public key as CBOR has it: what it says by number.
type coseKey struct {
	ints  map[int64]int64
	bytes map[int64][]byte
}

// parseCOSE reads the CBOR map of integers and byte strings that a COSE public
// key is.
func parseCOSE(b []byte) (coseKey, error) {
	k := coseKey{map[int64]int64{}, map[int64][]byte{}}
	bad := errors.New("the security key's public key does not parse")
	head := func() (major byte, n uint64, ok bool) {
		if len(b) == 0 {
			return 0, 0, false
		}
		major, n = b[0]>>5, uint64(b[0]&31)
		b = b[1:]
		if n < 24 {
			return major, n, true
		}
		if n > 26 {
			return 0, 0, false
		}
		size := 1 << (n - 24)
		if len(b) < size {
			return 0, 0, false
		}
		n = 0
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		b = b[size:]
		return major, n, true
	}
	integer := func(major byte, n uint64) int64 {
		if major == 1 {
			return -1 - int64(n)
		}
		return int64(n)
	}
	major, count, ok := head()
	if !ok || major != 5 || count > 16 {
		return k, bad
	}
	for range count {
		m, n, ok := head()
		if !ok || m > 1 {
			return k, bad
		}
		key := integer(m, n)
		m, n, ok = head()
		switch {
		case ok && m <= 1:
			k.ints[key] = integer(m, n)
		case ok && m == 2 && n <= uint64(len(b)):
			k.bytes[key], b = b[:n], b[n:]
		default:
			return k, bad
		}
	}
	return k, nil
}

// ecdsaBlob is r and s, one after the other as CNG has them, as SSH has them.
func ecdsaBlob(rs []byte) ([]byte, error) {
	if len(rs) == 0 || len(rs)%2 != 0 {
		return nil, errors.New("the signature does not parse")
	}
	n := len(rs) / 2
	return ssh.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(rs[:n]), new(big.Int).SetBytes(rs[n:])}), nil
}
