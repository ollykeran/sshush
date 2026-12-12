package securesign

import (
	"bytes"
	"crypto/elliptic"
	"errors"
)

// derReader reads DER in place: what it returns slices its input, so a key
// read from secure memory stays there.
type derReader struct {
	b  []byte
	ok bool
}

// next reads an element with this tag and returns its contents.
func (r *derReader) next(tag byte) []byte {
	if !r.ok || len(r.b) < 2 || r.b[0] != tag {
		r.ok = false
		return nil
	}
	n, i := int(r.b[1]), 2
	if n >= 0x80 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(r.b) < 2+k {
			r.ok = false
			return nil
		}
		n = 0
		for _, c := range r.b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		i += k
	}
	if len(r.b)-i < n {
		r.ok = false
		return nil
	}
	c := r.b[i : i+n : i+n]
	r.b = r.b[i+n:]
	return c
}

// integer reads a non-negative INTEGER's magnitude.
func (r *derReader) integer() []byte {
	c := r.next(tagInteger)
	if len(c) > 0 && c[0]&0x80 != 0 {
		r.ok = false
	}
	for len(c) > 0 && c[0] == 0 {
		c = c[1:]
	}
	return c
}

func (r *derReader) seq() *derReader { return &derReader{b: r.next(tagSequence), ok: r.ok} }

var errPKCS8 = errors.New("securesign: malformed PKCS#8 key")

// ParsePKCS8 reads an RSA or ECDSA key in PKCS#8 into its parts, in place:
// they slice der. An ECDSA key must have its public point, as Go writes it.
func ParsePKCS8(der []byte) (*RSAParts, *ECParts, error) {
	top := (&derReader{b: der, ok: true}).seq()
	top.integer() // version
	alg := top.seq()
	oid := alg.next(tagOID)
	var curveOID []byte
	if bytes.Equal(oid, oidECPublicKey) {
		curveOID = alg.next(tagOID)
	}
	inner := &derReader{b: top.next(tagOctets), ok: top.ok}
	if !alg.ok || !inner.ok {
		return nil, nil, errPKCS8
	}
	switch {
	case bytes.Equal(oid, oidRSA):
		k := inner.seq()
		if v := k.integer(); len(v) != 0 {
			return nil, nil, errors.New("securesign: multi-prime RSA keys are not supported")
		}
		var p RSAParts
		p.N, p.E, p.D, p.P, p.Q = k.integer(), k.integer(), k.integer(), k.integer(), k.integer()
		p.Dp, p.Dq, p.Qinv = k.integer(), k.integer(), k.integer()
		if !k.ok {
			return nil, nil, errPKCS8
		}
		return &p, nil, nil
	case bytes.Equal(oid, oidECPublicKey):
		var curve elliptic.Curve
		switch {
		case bytes.Equal(curveOID, oidP256):
			curve = elliptic.P256()
		case bytes.Equal(curveOID, oidP384):
			curve = elliptic.P384()
		case bytes.Equal(curveOID, oidP521):
			curve = elliptic.P521()
		default:
			return nil, nil, errors.New("securesign: unsupported curve")
		}
		k := inner.seq()
		k.integer() // version
		e := ECParts{Curve: curve, D: k.next(tagOctets)}
		if len(k.b) > 0 && k.b[0] == 0xa0 { // the curve again
			k.next(0xa0)
		}
		pub := &derReader{b: k.next(tagExplicit1), ok: k.ok}
		bits := pub.next(tagBitString)
		if !pub.ok || len(bits) < 2 || bits[0] != 0 {
			return nil, nil, errors.New("securesign: ECDSA key without its public key")
		}
		e.Point = bits[1:]
		return nil, &e, nil
	}
	return nil, nil, errors.New("securesign: not an RSA or ECDSA key")
}
