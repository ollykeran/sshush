package securesign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
)

// Sign signs data with a key kept in the vault's encoding (see
// [Private.Encoded]), leaving nothing of it behind: Ed25519 is signed here
// with every secret on securemem.Do's stack; RSA and ECDSA by Windows' CNG,
// which wipes its copy, or elsewhere by Go inside securemem.Do, with what
// was parsed wiped after. pub is the key's public key, and algorithm the
// signature's, as for ssh.AlgorithmSigner ("" for the key's own).
//
// The signature is checked against pub before it is returned.
func Sign(pub ssh.PublicKey, encoded, data []byte, algorithm string) (*ssh.Signature, error) {
	format, hash, err := signatureAlgorithm(pub, algorithm)
	if err != nil {
		return nil, err
	}
	var sig *ssh.Signature
	securemem.Do(func() {
		var blob []byte
		if pub.Type() == ssh.KeyAlgoED25519 {
			blob, err = signEd25519(encoded, data)
		} else {
			blob, err = signPKCS8(pub.Type(), encoded, digest(hash, data), hash)
		}
		if err == nil {
			sig = &ssh.Signature{Format: format, Blob: blob}
		}
	})
	if err != nil {
		return nil, err
	}
	if err := pub.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("securesign: the signature is not by this key: %w", err)
	}
	return sig, nil
}

// signatureAlgorithm is the signature format and hash for algorithm, as
// x/crypto/ssh's signers have them: an RSA key's own is ssh-rsa, SHA-1.
func signatureAlgorithm(pub ssh.PublicKey, algorithm string) (string, crypto.Hash, error) {
	t := pub.Type()
	if algorithm == "" {
		algorithm = t
	}
	switch t {
	case ssh.KeyAlgoED25519:
		if algorithm == t {
			return t, 0, nil
		}
	case ssh.KeyAlgoRSA:
		switch algorithm {
		case ssh.KeyAlgoRSA:
			return algorithm, crypto.SHA1, nil
		case ssh.KeyAlgoRSASHA256:
			return algorithm, crypto.SHA256, nil
		case ssh.KeyAlgoRSASHA512:
			return algorithm, crypto.SHA512, nil
		}
	case ssh.KeyAlgoECDSA256:
		if algorithm == t {
			return t, crypto.SHA256, nil
		}
	case ssh.KeyAlgoECDSA384:
		if algorithm == t {
			return t, crypto.SHA384, nil
		}
	case ssh.KeyAlgoECDSA521:
		if algorithm == t {
			return t, crypto.SHA512, nil
		}
	default:
		return "", 0, fmt.Errorf("securesign: unsupported key type %q", t)
	}
	return "", 0, fmt.Errorf("securesign: signature algorithm %q is not for a %s key", algorithm, t)
}

func digest(hash crypto.Hash, data []byte) []byte {
	switch hash {
	case crypto.SHA1:
		d := sha1.Sum(data)
		return d[:]
	case crypto.SHA256:
		d := sha256.Sum256(data)
		return d[:]
	case crypto.SHA384:
		d := sha512.Sum384(data)
		return d[:]
	default:
		d := sha512.Sum512(data)
		return d[:]
	}
}

// signEd25519 is RFC 8032's Ed25519 for the key with this seed. Its secrets
// (the hash of the seed, the scalar, the nonce) are kept in variables that
// do not leave the stack, which securemem.Do burns, and hash states that are
// wiped.
func signEd25519(seed, message []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("securesign: malformed Ed25519 key")
	}
	var h [64]byte
	sum512(&h, seed)
	defer clear(h[:])
	var s edwards25519.Scalar
	if _, err := s.SetBytesWithClamping(h[:32]); err != nil {
		return nil, err
	}
	defer s.Set(edwards25519.NewScalar())
	var A edwards25519.Point
	A.ScalarBaseMult(&s)
	pub := A.Bytes()

	var nonce [64]byte
	sum512(&nonce, h[32:], message)
	defer clear(nonce[:])
	var r edwards25519.Scalar
	if _, err := r.SetUniformBytes(nonce[:]); err != nil {
		return nil, err
	}
	defer r.Set(edwards25519.NewScalar())
	var R edwards25519.Point
	R.ScalarBaseMult(&r)

	var kh [64]byte
	sum512(&kh, R.Bytes(), pub, message) // nothing secret
	var k edwards25519.Scalar
	if _, err := k.SetUniformBytes(kh[:]); err != nil {
		return nil, err
	}
	var S edwards25519.Scalar
	S.MultiplyAdd(&k, &s, &r)

	sig := make([]byte, ed25519.SignatureSize)
	copy(sig, R.Bytes())
	copy(sig[32:], S.Bytes())
	return sig, nil
}

// sum512 puts the SHA-512 of parts in out, and wipes the hash's state.
func sum512(out *[64]byte, parts ...[]byte) {
	d := sha512.New()
	defer securemem.Wipe(d)
	for _, p := range parts {
		d.Write(p)
	}
	d.Sum(out[:0])
}

// ecdsaBlob is an ECDSA signature, r and s, as SSH has it.
func ecdsaBlob(r, s *big.Int) []byte {
	return ssh.Marshal(struct{ R, S *big.Int }{r, s})
}

// curveOf is the curve of an ECDSA key of type t.
func curveOf(t string) elliptic.Curve {
	switch t {
	case ssh.KeyAlgoECDSA256:
		return elliptic.P256()
	case ssh.KeyAlgoECDSA384:
		return elliptic.P384()
	case ssh.KeyAlgoECDSA521:
		return elliptic.P521()
	}
	return nil
}
