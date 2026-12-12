// Package securewire lays out SSH wire format in secure memory.
//
// ssh.Marshal builds a message on the heap, growing it as it goes and
// copying each big integer out through big.Int.Bytes, and none of those
// copies is ever cleared. A message built here is measured first and then
// written once into a buffer from [securemem.New], the big integers straight
// from their limbs, so a passphrase or a private key in it leaves no copy
// behind but the one the caller frees.
package securewire

import (
	"encoding/binary"
	"math/big"

	"github.com/ollykeran/sshush/internal/securemem"
)

// A Field is one part of a message.
type Field interface {
	size() int
	put(b []byte) int // writes the field at the start of b, and says how much
}

// Build returns the fields one after another, in memory from
// [securemem.New], for the caller to [securemem.Free].
func Build(fields ...Field) []byte {
	n := 0
	for _, f := range fields {
		n += f.size()
	}
	b := securemem.New(n)
	put(b, fields)
	return b
}

// Frame is Build for a whole agent message: its length, then the fields.
func Frame(fields ...Field) []byte { return Build(Nested(fields...)) }

func put(b []byte, fields []Field) {
	at := 0
	for _, f := range fields {
		at += f.put(b[at:])
	}
}

type byteField byte

// Byte is a single byte, such as a message's type.
func Byte(v byte) Field { return byteField(v) }

func (f byteField) size() int        { return 1 }
func (f byteField) put(b []byte) int { b[0] = byte(f); return 1 }

type uint32Field uint32

// Uint32 is a big-endian uint32.
func Uint32(v uint32) Field { return uint32Field(v) }

func (f uint32Field) size() int { return 4 }
func (f uint32Field) put(b []byte) int {
	binary.BigEndian.PutUint32(b, uint32(f))
	return 4
}

type rawField []byte

// Raw is b as it is, with no length before it.
func Raw(b []byte) Field { return rawField(b) }

func (f rawField) size() int        { return len(f) }
func (f rawField) put(b []byte) int { return copy(b, f) }

// String is an SSH string: b's length, then b.
func String(b []byte) Field { return Nested(Raw(b)) }

type textField string

// Text is String for a Go string, which should hold nothing secret.
func Text(s string) Field { return textField(s) }

func (f textField) size() int { return 4 + len(f) }
func (f textField) put(b []byte) int {
	binary.BigEndian.PutUint32(b, uint32(len(f)))
	return 4 + copy(b[4:], f)
}

type nestedField []Field

// Nested is an SSH string whose contents are fields.
func Nested(fields ...Field) Field { return nestedField(fields) }

func (f nestedField) size() int {
	n := 4
	for _, g := range f {
		n += g.size()
	}
	return n
}

func (f nestedField) put(b []byte) int {
	n := f.size()
	binary.BigEndian.PutUint32(b, uint32(n-4))
	put(b[4:n], f)
	return n
}

type mpintField struct{ n *big.Int }

// MPInt is an SSH mpint, as ssh.Marshal writes it, for an integer that is
// not negative. Its bytes are written from n's limbs (big.Int.FillBytes),
// with no copy of them made on the way.
func MPInt(n *big.Int) Field {
	if n.Sign() < 0 {
		panic("securewire: negative mpint")
	}
	return mpintField{n}
}

// length is how many bytes the integer takes: none for zero, and a leading
// zero byte where its top bit is set, so it does not read as negative.
func (f mpintField) length() int {
	if f.n.Sign() == 0 {
		return 0
	}
	return 1 + f.n.BitLen()/8
}

func (f mpintField) size() int { return 4 + f.length() }

func (f mpintField) put(b []byte) int {
	n := f.length()
	binary.BigEndian.PutUint32(b, uint32(n))
	if n > 0 {
		f.n.FillBytes(b[4 : 4+n])
	}
	return 4 + n
}
