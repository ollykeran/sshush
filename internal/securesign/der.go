package securesign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"

	"github.com/ollykeran/sshush/internal/securemem"
)

// PKCS#8, written into secure memory. x509.MarshalPKCS8PrivateKey builds it
// with a growing buffer and from big.Int.Bytes(), and leaves copies of the
// key in every buffer it outgrew; this writes it once, into a buffer of the
// right size, from parts in secure memory. The result is byte for byte what
// x509 writes (see the tests).

// node is a DER element: a leaf with its contents, or a constructed one
// with its children. Leaves only point at their contents.
type node struct {
	tag  byte
	data []byte
	pad  bool // an INTEGER that needs a leading zero byte
	kids []node
}

func (n node) contentLen() int {
	if n.kids == nil {
		if n.pad {
			return len(n.data) + 1
		}
		return len(n.data)
	}
	total := 0
	for _, k := range n.kids {
		total += k.size()
	}
	return total
}

func lenLen(n int) int {
	switch {
	case n < 0x80:
		return 1
	case n < 0x100:
		return 2
	case n < 0x10000:
		return 3
	default:
		return 4
	}
}

func (n node) size() int {
	c := n.contentLen()
	return 1 + lenLen(c) + c
}

// write writes n at the start of dst, which has room for it, and returns how
// much it wrote.
func (n node) write(dst []byte) int {
	c := n.contentLen()
	dst[0] = n.tag
	i := 1
	switch lenLen(c) {
	case 1:
		dst[i] = byte(c)
	case 2:
		dst[i], dst[i+1] = 0x81, byte(c)
	case 3:
		dst[i], dst[i+1], dst[i+2] = 0x82, byte(c>>8), byte(c)
	default:
		dst[i], dst[i+1], dst[i+2], dst[i+3] = 0x83, byte(c>>16), byte(c>>8), byte(c)
	}
	i += lenLen(c)
	if n.kids == nil {
		if n.pad {
			dst[i] = 0
			i++
		}
		return i + copy(dst[i:], n.data)
	}
	for _, k := range n.kids {
		i += k.write(dst[i:])
	}
	return i
}

// encode writes n into a new secure memory buffer of its size.
func encode(n node) []byte {
	out := securemem.New(n.size())
	n.write(out)
	return out
}

const (
	tagInteger   = 0x02
	tagBitString = 0x03
	tagOctets    = 0x04
	tagNull      = 0x05
	tagOID       = 0x06
	tagSequence  = 0x30
	tagExplicit1 = 0xa1
)

// integer is a DER INTEGER for the unsigned big-endian number b.
func integer(b []byte) node {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return node{tag: tagInteger, data: b, pad: len(b) == 0 || b[0]&0x80 != 0}
}

func seq(kids ...node) node { return node{tag: tagSequence, kids: kids} }

var (
	oidRSA         = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
	oidECPublicKey = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	oidP256        = []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	oidP384        = []byte{0x2b, 0x81, 0x04, 0x00, 0x22}
	oidP521        = []byte{0x2b, 0x81, 0x04, 0x00, 0x23}
)

// RSAParts are an RSA key's numbers, unsigned big-endian. Those that are
// secret should be in secure memory.
type RSAParts struct {
	N, E, D, P, Q, Qinv []byte
	Dp, Dq              []byte // read by ParsePKCS8; MarshalRSA works them out
}

// MarshalRSA writes the key as PKCS#8 into secure memory. dP and dQ are
// worked out here, in secure memory.
func MarshalRSA(k RSAParts) ([]byte, error) {
	if len(k.P) == 0 || len(k.Q) == 0 || len(k.D) == 0 || len(k.Qinv) == 0 {
		return nil, errors.New("securesign: incomplete RSA key")
	}
	dp, err := dModPrimeMinusOne(k.D, k.P)
	if err != nil {
		return nil, err
	}
	defer securemem.Free(dp)
	dq, err := dModPrimeMinusOne(k.D, k.Q)
	if err != nil {
		return nil, err
	}
	defer securemem.Free(dq)
	pkcs1 := seq(integer(nil), integer(k.N), integer(k.E), integer(k.D), integer(k.P), integer(k.Q),
		integer(dp), integer(dq), integer(k.Qinv))
	return encode(seq(
		integer(nil),
		seq(node{tag: tagOID, data: oidRSA}, node{tag: tagNull, data: []byte{}}),
		node{tag: tagOctets, kids: []node{pkcs1}},
	)), nil
}

// ECParts are an ECDSA key: its curve, its private scalar (unsigned
// big-endian, in secure memory) and its public point, uncompressed.
type ECParts struct {
	Curve elliptic.Curve
	D     []byte
	Point []byte
}

// MarshalEC writes the key as PKCS#8 into secure memory.
func MarshalEC(k ECParts) ([]byte, error) {
	var oid []byte
	switch k.Curve {
	case elliptic.P256():
		oid = oidP256
	case elliptic.P384():
		oid = oidP384
	case elliptic.P521():
		oid = oidP521
	default:
		return nil, errors.New("securesign: unsupported curve")
	}
	size := (k.Curve.Params().BitSize + 7) / 8
	d := k.D
	for len(d) > size && d[0] == 0 {
		d = d[1:]
	}
	if len(d) > size || len(k.Point) != 1+2*size || k.Point[0] != 4 {
		return nil, errors.New("securesign: malformed ECDSA key")
	}
	padded := securemem.New(size) // as long as the curve, as SEC 1 has it
	defer securemem.Free(padded)
	copy(padded[size-len(d):], d)
	sec1 := seq(
		integer([]byte{1}),
		node{tag: tagOctets, data: padded},
		node{tag: tagExplicit1, kids: []node{{tag: tagBitString, data: k.Point, pad: true}}},
	)
	return encode(seq(
		integer(nil),
		seq(node{tag: tagOID, data: oidECPublicKey}, node{tag: tagOID, data: oid}),
		node{tag: tagOctets, kids: []node{sec1}},
	)), nil
}

// MarshalKey writes an *rsa.PrivateKey or *ecdsa.PrivateKey as PKCS#8 into
// secure memory, as x509.MarshalPKCS8PrivateKey would. An RSA key must have
// two primes and its CRT coefficient (Precomputed.Qinv) set.
func MarshalKey(key any) ([]byte, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 || k.Precomputed.Qinv == nil {
			return nil, errors.New("securesign: RSA key needs two primes and Qinv")
		}
		var parts RSAParts
		var free []([]byte)
		defer func() {
			for _, b := range free {
				securemem.Free(b)
			}
		}()
		for _, f := range []struct {
			dst *[]byte
			n   *big.Int
		}{{&parts.D, k.D}, {&parts.P, k.Primes[0]}, {&parts.Q, k.Primes[1]}, {&parts.Qinv, k.Precomputed.Qinv}} {
			*f.dst = fill(f.n)
			free = append(free, *f.dst)
		}
		parts.N, parts.E = k.N.Bytes(), big.NewInt(int64(k.E)).Bytes()
		return MarshalRSA(parts)
	case *ecdsa.PrivateKey:
		d := fill(k.D)
		defer securemem.Free(d)
		//nolint:staticcheck // the public point, which is no secret
		point := elliptic.Marshal(k.Curve, k.X, k.Y)
		return MarshalEC(ECParts{Curve: k.Curve, D: d, Point: point})
	default:
		return nil, errors.New("securesign: not an RSA or ECDSA key")
	}
}

// fill is n, unsigned big-endian, in secure memory.
func fill(n *big.Int) []byte {
	b := securemem.New((n.BitLen() + 7) / 8)
	n.FillBytes(b)
	return b
}

// dModPrimeMinusOne is d mod (p-1), in secure memory, worked out a bit at a
// time with no branch on the numbers. p is odd, so p-1 is p with its low bit
// clear.
func dModPrimeMinusOne(d, p []byte) ([]byte, error) {
	for len(p) > 0 && p[0] == 0 {
		p = p[1:]
	}
	if len(p) == 0 || p[len(p)-1]&1 == 0 {
		return nil, errors.New("securesign: RSA prime is not odd")
	}
	n := len(p) + 1 // room for r < 2m
	buf := securemem.New(3 * n)
	defer securemem.Free(buf)
	m, r, t := buf[:n], buf[n:2*n], buf[2*n:]
	copy(m[1:], p)
	m[n-1] &^= 1
	for _, by := range d {
		for bit := 7; bit >= 0; bit-- {
			// r = r<<1 | bit
			carry := (by >> bit) & 1
			for i := n - 1; i >= 0; i-- {
				v := r[i]
				r[i] = v<<1 | carry
				carry = v >> 7
			}
			// t = r - m; keep t unless that borrowed
			var borrow int
			for i := n - 1; i >= 0; i-- {
				v := int(r[i]) - int(m[i]) - borrow
				t[i] = byte(v)
				borrow = (v >> 8) & 1
			}
			mask := byte(borrow) - 1 // 0xff to keep t
			for i := range r {
				r[i] = r[i]&^mask | t[i]&mask
			}
		}
	}
	out := securemem.New(n - 1)
	copy(out, r[1:])
	return out, nil
}
