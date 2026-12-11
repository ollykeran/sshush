package securesign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"

	"github.com/ollykeran/sshush/internal/securemem"
)

// signGo signs digest with Go's crypto/rsa or crypto/ecdsa, and wipes the
// key it made after. What those packages copy of it on the way is left to
// securemem.Do: runtime/secret erases it where Go has it.
func signGo(keyType string, der, digest []byte, hash crypto.Hash) ([]byte, error) {
	rp, ep, err := ParsePKCS8(der)
	if err != nil {
		return nil, err
	}
	if rp != nil {
		n := func(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
		k := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: n(rp.N), E: int(n(rp.E).Int64())},
			D:         n(rp.D),
			Primes:    []*big.Int{n(rp.P), n(rp.Q)},
		}
		k.Precomputed.Dp, k.Precomputed.Dq, k.Precomputed.Qinv = n(rp.Dp), n(rp.Dq), n(rp.Qinv)
		defer securemem.WipeKey(k)
		k.Precompute()
		return rsa.SignPKCS1v15(nil, k, hash, digest)
	}
	if curveOf(keyType) != ep.Curve {
		return nil, errors.New("securesign: key is not of its public key's curve")
	}
	size := (ep.Curve.Params().BitSize + 7) / 8
	if len(ep.D) != size {
		return nil, errPKCS8
	}
	k, err := ecdsa.ParseRawPrivateKey(ep.Curve, ep.D)
	if err != nil {
		return nil, err
	}
	defer securemem.WipeKey(k)
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		return nil, err
	}
	return ecdsaBlob(r, s), nil
}
