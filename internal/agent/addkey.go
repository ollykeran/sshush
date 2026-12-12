package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Requests to add a key carry its private key. Read by sshagent.ServeAgent,
// they went through buffers of its own and were parsed onto the heap, and
// all of it was left there. The connection (skConn) reads them into secure
// memory instead and has them parsed here, in securemem.Do, and an agent
// that keeps its own copy of a key added to it ([KeyCopier]) has what was
// parsed zeroed once it has it.
//
// What is parsed, and how, is x/crypto/ssh/agent's (server.go): the same
// messages, the same checks. One difference: ssh.Unmarshal's byte fields are
// slices of the request, which is freed after, so whatever an agent may keep
// (a certificate, a constraint's details, an Ed25519 key) is copied out of it.

// KeyCopier is implemented by an agent that keeps a copy of its own of a key
// added to it, such as the vault (encrypted), and so lets what it was given
// be zeroed after Add.
type KeyCopier interface {
	CopiesAddedKeys() bool
}

// copiesAddedKeys is whether ext lets an added key be zeroed after Add.
func copiesAddedKeys(ext sshagent.ExtendedAgent) bool {
	c, ok := ext.(KeyCopier)
	return ok && c.CopiesAddedKeys()
}

// addSecretly answers a request, b, to add a key of a type parseKeyAdd
// knows, and reports whether it was one: it is parsed and added in
// securemem.Do, and zeroed after if the agent keeps a copy. b is the
// caller's to free.
func (c *skConn) addSecretly(b []byte) (handled bool, err error) {
	securemem.Do(func() {
		var key sshagent.AddedKey
		key, handled, err = parseKeyAdd(b)
		if !handled || err != nil {
			return
		}
		copies := copiesAddedKeys(c.agent.inner)
		if r, ok := key.PrivateKey.(*rsa.PrivateKey); ok && !copies {
			r.Precomputed.Qinv = nil // worked out again, rather than trusted
			r.Precompute()
		}
		err = c.agent.Add(key)
		if copies {
			securemem.WipeKey(key.PrivateKey)
		}
	})
	return handled, err
}

// msgLock and msgUnlock are SSH_AGENTC_LOCK and SSH_AGENTC_UNLOCK, whose
// requests carry a passphrase.
const (
	msgLock   = 22
	msgUnlock = 23
)

// lockSecretly answers a request, b, to lock or unlock the agent, as
// ServeAgent would, and reports whether it was one: in securemem.Do, leaving
// no copy of the passphrase, but for an agent that is no [KeyCopier], which may
// keep what it is given. b is the caller's to free.
func (c *skConn) lockSecretly(b []byte) (handled bool, err error) {
	if len(b) == 0 || (b[0] != msgLock && b[0] != msgUnlock) {
		return false, nil
	}
	r := reader{b: b[1:], ok: true}
	pass := r.string()
	if !r.ok || len(r.b) != 0 {
		return true, ErrBadRequest
	}
	if b[0] == msgLock && !copiesAddedKeys(c.agent.inner) {
		// x/crypto's keyring keeps the slice itself to check Unlock's against,
		// and b is freed after this.
		pass = bytes.Clone(pass)
	}
	securemem.Do(func() {
		if b[0] == msgLock {
			err = c.agent.Lock(pass)
		} else {
			err = c.agent.Unlock(pass)
		}
	})
	return true, err
}

// reader reads SSH wire format in place.
type reader struct {
	b  []byte
	ok bool
}

func (r *reader) string() []byte {
	if !r.ok || len(r.b) < 4 {
		r.ok = false
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		r.ok = false
		return nil
	}
	s := r.b[4 : 4+n : 4+n]
	r.b = r.b[4+n:]
	return s
}

// secretOps are the sshush-op operations whose requests carry a passphrase,
// a recovery phrase, a wrapping key or a private key.
var secretOps = map[byte]bool{
	OpLock: true, OpUnlock: true, OpUnlockRecovery: true, OpAddKey: true, OpRotateKey: true,
	OpChangePassphrase: true, OpSetRecovery: true, OpUnlockWrapped: true, OpWrapMasterKey: true,
}

// msgExtension and msgExtensionFailure are SSH_AGENTC_EXTENSION and
// SSH_AGENT_EXTENSION_FAILURE.
const (
	msgExtension        = 27
	msgExtensionFailure = 28
)

// extendSecretly answers a request, b, for one of secretOps, as ServeAgent
// would, and reports whether it was one: in securemem.Do, leaving no copy
// of b. b is the caller's to free.
func (c *skConn) extendSecretly(b []byte) (reply []byte, handled bool) {
	if len(b) == 0 || b[0] != msgExtension {
		return nil, false
	}
	var req struct {
		Type     string `sshtype:"27"`
		Contents []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b, &req) != nil || req.Type != ExtensionOp {
		return nil, false
	}
	op, _, err := DecodeOpRequest(req.Contents)
	if err != nil || !secretOps[op] {
		return nil, false
	}
	securemem.Do(func() {
		var res []byte
		res, err = c.agent.Extension(req.Type, req.Contents)
		switch {
		case errors.Is(err, sshagent.ErrExtensionUnsupported):
			reply = []byte{msgFailure}
		case err != nil:
			reply = []byte{msgExtensionFailure}
		case len(res) == 0:
			reply = []byte{msgSuccess}
		default:
			reply = res
		}
	})
	return reply, true
}

type rsaKeyMsg struct {
	Type        string `sshtype:"17|25"`
	N           *big.Int
	E           *big.Int
	D           *big.Int
	Iqmp        *big.Int // IQMP = Inverse Q Mod P
	P           *big.Int
	Q           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ecdsaKeyMsg struct {
	Type        string `sshtype:"17|25"`
	Curve       string
	KeyBytes    []byte
	D           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ed25519KeyMsg struct {
	Type        string `sshtype:"17|25"`
	Pub         []byte
	Priv        []byte
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type rsaCertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	D           *big.Int
	Iqmp        *big.Int // IQMP = Inverse Q Mod P
	P           *big.Int
	Q           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ecdsaCertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	D           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ed25519CertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	Pub         []byte
	Priv        []byte
	Comments    string
	Constraints []byte `ssh:"rest"`
}

// parseKeyAdd reads a request to add an RSA, ECDSA or Ed25519 key, or a
// certificate for one. ok is false for any other request, which is left to
// sshagent.ServeAgent. Whatever it parsed but does not return is zeroed.
func parseKeyAdd(b []byte) (key sshagent.AddedKey, ok bool, err error) {
	if len(b) == 0 || (b[0] != msgAdd && b[0] != msgAddConstrained) {
		return key, false, nil
	}
	var head struct {
		Type string `sshtype:"17|25"`
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b, &head) != nil {
		return key, false, nil
	}
	var parsed *sshagent.AddedKey
	switch head.Type {
	case ssh.KeyAlgoRSA:
		parsed, err = parseRSAKey(b)
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		parsed, err = parseECDSAKey(b)
	case ssh.KeyAlgoED25519:
		parsed, err = parseEd25519Key(b)
	case ssh.CertAlgoRSAv01:
		parsed, err = parseRSACert(b)
	case ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01:
		parsed, err = parseECDSACert(b)
	case ssh.CertAlgoED25519v01:
		parsed, err = parseEd25519Cert(b)
	default:
		return key, false, nil
	}
	if err != nil {
		return key, true, err
	}
	return *parsed, true, nil
}

// rsaKey is an RSA key from the numbers in a request. Unlike x/crypto's, it
// is not Precomputed: that copies the key into buffers nothing wipes. Its
// CRT coefficient is the request's (q⁻¹ mod p, as PKCS #1 has it), which is
// checked where it is used (securesign.MarshalRSA, crypto/rsa); an agent
// that signs with it as it is has it Precomputed (see addSecretly).
func rsaKey(n, e, d, p, q, iqmp *big.Int) *rsa.PrivateKey {
	k := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{E: int(e.Int64()), N: n},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	k.Precomputed.Qinv = iqmp
	return k
}

// wipeInts zeroes big integers parsed from a request and not kept.
func wipeInts(ints ...*big.Int) {
	for _, i := range ints {
		if i != nil {
			clear(i.Bits())
		}
	}
}

// checkRSAKeyParams enforces the same bounds as parseRSA in the ssh package,
// and caps the prime factors: Precompute is cubic in their size.
func checkRSAKeyParams(n, e, p, q *big.Int) error {
	if n.BitLen() > 16384 {
		return errors.New("agent: RSA modulus too large")
	}
	if p.BitLen() > 8192 || q.BitLen() > 8192 {
		return errors.New("agent: RSA prime too large")
	}
	if e.BitLen() > 24 {
		return errors.New("agent: RSA public exponent too large")
	}
	if v := e.Int64(); v < 3 || v&1 == 0 {
		return errors.New("agent: incorrect RSA public exponent")
	}
	return nil
}

func parseRSAKey(req []byte) (*sshagent.AddedKey, error) {
	var k rsaKeyMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	if err := checkRSAKeyParams(k.N, k.E, k.P, k.Q); err != nil {
		wipeInts(k.D, k.P, k.Q, k.Iqmp)
		return nil, err
	}
	return withConstraints(&sshagent.AddedKey{PrivateKey: rsaKey(k.N, k.E, k.D, k.P, k.Q, k.Iqmp), Comment: k.Comments}, k.Constraints)
}

func parseEd25519Key(req []byte) (*sshagent.AddedKey, error) {
	var k ed25519KeyMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	if len(k.Priv) != ed25519.PrivateKeySize {
		clear(k.Priv)
		return nil, fmt.Errorf("agent: bad ED25519 key size: %d", len(k.Priv))
	}
	priv := ed25519.PrivateKey(bytes.Clone(k.Priv))
	return withConstraints(&sshagent.AddedKey{PrivateKey: &priv, Comment: k.Comments}, k.Constraints)
}

func unmarshalECDSA(curveName string, keyBytes []byte, d *big.Int) (*ecdsa.PrivateKey, error) {
	priv := &ecdsa.PrivateKey{D: d}
	switch curveName {
	case "nistp256":
		priv.Curve = elliptic.P256()
	case "nistp384":
		priv.Curve = elliptic.P384()
	case "nistp521":
		priv.Curve = elliptic.P521()
	default:
		wipeInts(d)
		return nil, fmt.Errorf("agent: unknown curve %q", curveName)
	}
	//nolint:staticcheck // as x/crypto/ssh/agent does: the point is checked here
	priv.X, priv.Y = elliptic.Unmarshal(priv.Curve, keyBytes)
	if priv.X == nil || priv.Y == nil {
		wipeInts(d)
		return nil, errors.New("agent: point not on curve")
	}
	return priv, nil
}

func parseECDSAKey(req []byte) (*sshagent.AddedKey, error) {
	var k ecdsaKeyMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	priv, err := unmarshalECDSA(k.Curve, k.KeyBytes, k.D)
	if err != nil {
		return nil, err
	}
	return withConstraints(&sshagent.AddedKey{PrivateKey: priv, Comment: k.Comments}, k.Constraints)
}

func parseCertificate(b []byte, what string) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(bytes.Clone(b))
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("agent: bad %s certificate", what)
	}
	return cert, nil
}

func parseRSACert(req []byte) (*sshagent.AddedKey, error) {
	var k rsaCertMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	cert, err := parseCertificate(k.CertBytes, "RSA")
	if err != nil {
		wipeInts(k.D, k.P, k.Q, k.Iqmp)
		return nil, err
	}
	var pub struct {
		Name string
		E    *big.Int
		N    *big.Int
	}
	if err := ssh.Unmarshal(cert.Key.Marshal(), &pub); err != nil {
		wipeInts(k.D, k.P, k.Q, k.Iqmp)
		return nil, fmt.Errorf("agent: Unmarshal failed to parse public key: %v", err)
	}
	if err := checkRSAKeyParams(pub.N, pub.E, k.P, k.Q); err != nil {
		wipeInts(k.D, k.P, k.Q, k.Iqmp)
		return nil, err
	}
	return withConstraints(&sshagent.AddedKey{PrivateKey: rsaKey(pub.N, pub.E, k.D, k.P, k.Q, k.Iqmp), Certificate: cert, Comment: k.Comments}, k.Constraints)
}

func parseECDSACert(req []byte) (*sshagent.AddedKey, error) {
	var k ecdsaCertMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	cert, err := parseCertificate(k.CertBytes, "ECDSA")
	if err != nil {
		wipeInts(k.D)
		return nil, err
	}
	var pub struct {
		Name string
		ID   string
		Key  []byte
	}
	if err := ssh.Unmarshal(cert.Key.Marshal(), &pub); err != nil {
		wipeInts(k.D)
		return nil, err
	}
	priv, err := unmarshalECDSA(pub.ID, pub.Key, k.D)
	if err != nil {
		return nil, err
	}
	return withConstraints(&sshagent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: k.Comments}, k.Constraints)
}

func parseEd25519Cert(req []byte) (*sshagent.AddedKey, error) {
	var k ed25519CertMsg
	if err := ssh.Unmarshal(req, &k); err != nil {
		return nil, err
	}
	cert, err := parseCertificate(k.CertBytes, "ED25519")
	if err != nil {
		clear(k.Priv)
		return nil, err
	}
	if len(k.Priv) != ed25519.PrivateKeySize {
		clear(k.Priv)
		return nil, fmt.Errorf("agent: bad ED25519 key size: %d", len(k.Priv))
	}
	priv := ed25519.PrivateKey(bytes.Clone(k.Priv))
	return withConstraints(&sshagent.AddedKey{PrivateKey: &priv, Certificate: cert, Comment: k.Comments}, k.Constraints)
}

// withConstraints sets key's constraints from what follows the key in the
// request, zeroing key's private parts if they cannot be read.
func withConstraints(key *sshagent.AddedKey, rest []byte) (*sshagent.AddedKey, error) {
	if err := parseConstraints(key, rest, false); err != nil {
		securemem.WipeKey(key.PrivateKey)
		return nil, err
	}
	return key, nil
}

// parseConstraints reads the constraints at the end of a request to add a
// key into key. With skProvider dropped, an sk-provider extension is left
// out: which library a security key is used with is always Windows'.
func parseConstraints(key *sshagent.AddedKey, rest []byte, dropSKProvider bool) error {
	for len(rest) > 0 {
		switch rest[0] {
		case constrainLifetime:
			if len(rest) < 5 {
				return ErrBadRequest
			}
			key.LifetimeSecs, rest = binary.BigEndian.Uint32(rest[1:]), rest[5:]
		case constrainConfirm:
			key.ConfirmBeforeUse, rest = true, rest[1:]
		case constrainExtension, 3:
			var e struct {
				Name    string
				Details []byte
				Rest    []byte `ssh:"rest"`
			}
			if ssh.Unmarshal(rest[1:], &e) != nil {
				return ErrBadRequest
			}
			if !dropSKProvider || e.Name != constraintSKProvider {
				key.ConstraintExtensions = append(key.ConstraintExtensions, sshagent.ConstraintExtension{ExtensionName: e.Name, ExtensionDetails: bytes.Clone(e.Details)})
			}
			rest = e.Rest
		default:
			return ErrBadRequest
		}
	}
	return nil
}
