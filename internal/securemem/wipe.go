package securemem

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"math/big"
	"reflect"
	"unsafe"
)

// Wipe zeroes what p points to, such as the cipher.Block aes.NewCipher returns
// or the cipher.AEAD of cipher.NewGCM, once it is no longer used. p must be a
// pointer (or an interface holding one) to memory with no pointers in it:
// zeroing a pointer behind the garbage collector's back could corrupt the
// heap, so for anything else Wipe panics.
func Wipe(p any) {
	v := reflect.ValueOf(p)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		panic(fmt.Sprintf("securemem: Wipe of %T, not a pointer", p))
	}
	t := v.Type().Elem()
	if hasPointers(t) {
		panic(fmt.Sprintf("securemem: Wipe of %T, which holds pointers", p))
	}
	clear(unsafe.Slice((*byte)(v.UnsafePointer()), t.Size()))
}

func hasPointers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return false
	case reflect.Array:
		return t.Len() > 0 && hasPointers(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if hasPointers(t.Field(i).Type) {
				return true
			}
		}
		return false
	}
	return true
}

// WipeKey zeroes the private parts of a private key once it is no longer used:
// an ed25519.PrivateKey, or the private integers of an *rsa.PrivateKey or
// *ecdsa.PrivateKey, including those in the precomputed key that crypto/rsa
// and crypto/ecdsa keep behind it. The public key is left as it was, since a
// signer's public key may share it. Other types are left alone.
func WipeKey(k any) {
	switch k := k.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	case *rsa.PrivateKey:
		if k == nil {
			return
		}
		wipeInt(k.D)
		for _, p := range k.Primes {
			wipeInt(p)
		}
		wipeInt(k.Precomputed.Dp)
		wipeInt(k.Precomputed.Dq)
		wipeInt(k.Precomputed.Qinv)
		for _, crt := range k.Precomputed.CRTValues {
			wipeInt(crt.Exp)
			wipeInt(crt.Coeff)
			wipeInt(crt.R)
		}
		wipeHidden(reflect.ValueOf(&k.Precomputed).Elem(), map[string]bool{})
	case *ecdsa.PrivateKey:
		if k == nil {
			return
		}
		wipeInt(k.D)
		wipeHidden(reflect.ValueOf(k).Elem(), map[string]bool{"PublicKey": true})
	}
}

func wipeInt(i *big.Int) {
	if i != nil {
		clear(i.Bits())
		i.SetInt64(0)
	}
}

// wipeHidden zeroes, in the unexported fields of struct v and everything they
// reach, every slice of integers or bytes and every integer array: the private
// key the standard library keeps unexported (crypto/internal/fips140), whose
// type this package cannot name. The fields named in skip are left alone, and
// so are exported fields, which WipeKey handles by name.
func wipeHidden(v reflect.Value, skip map[string]bool) {
	seen := map[unsafe.Pointer]bool{}
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.IsExported() || skip[f.Name] {
			continue
		}
		wipeAll(field(v, i), seen)
	}
}

// field is v's i-th field, made settable though it is unexported. v must be
// addressable.
func field(v reflect.Value, i int) reflect.Value {
	f := v.Field(i)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// wipeAll zeroes the integer data in everything v reaches. It writes only
// integers, never a pointer, so the garbage collector is not disturbed.
func wipeAll(v reflect.Value, seen map[unsafe.Pointer]bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.UnsafePointer()] {
			return
		}
		seen[v.UnsafePointer()] = true
		wipeAll(v.Elem(), seen)
	case reflect.Interface:
		if !v.IsNil() {
			e := v.Elem()
			if e.Kind() == reflect.Pointer {
				wipeAll(e, seen)
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			wipeAll(field(v, i), seen)
		}
	case reflect.Slice:
		if v.IsNil() || v.Len() == 0 {
			return
		}
		if !hasPointers(v.Type().Elem()) {
			clear(unsafe.Slice((*byte)(v.UnsafePointer()), uintptr(v.Len())*v.Type().Elem().Size()))
			return
		}
		for i := range v.Len() {
			wipeAll(v.Index(i), seen)
		}
	case reflect.Array:
		if !hasPointers(v.Type()) {
			clear(unsafe.Slice((*byte)(unsafe.Pointer(v.UnsafeAddr())), v.Type().Size()))
			return
		}
		for i := range v.Len() {
			wipeAll(v.Index(i), seen)
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(0)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(0)
	}
}
