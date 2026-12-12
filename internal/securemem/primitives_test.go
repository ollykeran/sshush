package securemem

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"os"
	"reflect"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ollykeran/sshush/internal/memscan"
)

// needle returns 32 random bytes, and the same bytes inverted: f makes the
// secret from the inverse, so the secret is in memory only where f puts it
// (and in the needle that looks for it).
func needle(t *testing.T) (secret, inverse []byte) {
	t.Helper()
	secret = make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	inverse = make([]byte, 32)
	for i, b := range secret {
		inverse[i] = ^b
	}
	return secret, inverse
}

// countInProcess counts secret in this process's memory, skipping the test
// where that cannot be done.
func countInProcess(t *testing.T, secret []byte) int {
	t.Helper()
	counts, err := memscan.Scan(os.Getpid(), []memscan.Needle{{Name: "s", Bytes: secret}})
	if errors.Is(err, memscan.ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return counts["s"]
}

//go:noinline
func onStack(inverse []byte) byte {
	var b [32]byte
	for i := range b {
		b[i] = ^inverse[i]
	}
	runtime.KeepAlive(&b) // in memory, not in registers
	return b[0]
}

// deep puts the secret on the stack under depth kilobytes of frames, below
// where the calls that follow reach and overwrite it.
//
//go:noinline
func deep(depth int, inverse []byte) byte {
	var pad [1024]byte
	if depth == 0 {
		return onStack(inverse) ^ pad[0]
	}
	return deep(depth-1, inverse) ^ pad[0]
}

func TestDoLeavesNothingOnTheStack(t *testing.T) {
	secret, inverse := needle(t)
	Do(func() { deep(16, inverse) })
	if n := countInProcess(t, secret); n != 1 {
		t.Errorf("found %d times after Do, want 1 (the needle)", n)
	}

	// Without Do the same is often left, on a goroutine that is still there,
	// though where the runtime has since reused that stack it is not: logged, to
	// show the test can see a leak.
	secret, inverse = needle(t)
	park := make(chan bool)
	done := make(chan bool)
	go func() { deep(16, inverse); done <- true; <-park }()
	<-done
	defer close(park)
	t.Logf("without Do: found %d times", countInProcess(t, secret))
}

func TestDoRepanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("recovered %v", r)
		}
	}()
	Do(func() { panic("boom") })
}

func TestDoRunsConcurrently(t *testing.T) {
	done := make(chan bool)
	for range 8 {
		go func() {
			ran := false
			Do(func() { ran = true })
			done <- ran
		}()
	}
	for range 8 {
		if !<-done {
			t.Error("f did not run")
		}
	}
}

func TestWipeAES(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []any{block, gcm} {
		Wipe(p)
		v := reflect.ValueOf(p)
		mem := unsafe.Slice((*byte)(v.UnsafePointer()), v.Type().Elem().Size())
		if !bytes.Equal(mem, make([]byte, len(mem))) {
			t.Errorf("%T not zeroed", p)
		}
	}
}

func TestWipeRefusesPointers(t *testing.T) {
	for _, p := range []any{&struct{ p *int }{}, struct{}{}, []byte{1}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Wipe(%T) did not panic", p)
				}
			}()
			Wipe(p)
		}()
	}
}

// nonzero counts the nonzero bytes of integer data reachable from v, as
// wipeAll would zero them.
func nonzero(v reflect.Value, seen map[unsafe.Pointer]bool) int {
	n := 0
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.UnsafePointer()] {
			return 0
		}
		seen[v.UnsafePointer()] = true
		return nonzero(v.Elem(), seen)
	case reflect.Struct:
		for i := range v.NumField() {
			n += nonzero(field(v, i), seen)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			return 0
		}
		if !hasPointers(v.Type().Elem()) {
			for _, b := range unsafe.Slice((*byte)(v.UnsafePointer()), uintptr(v.Len())*v.Type().Elem().Size()) {
				if b != 0 {
					n++
				}
			}
			return n
		}
		for i := range v.Len() {
			n += nonzero(v.Index(i), seen)
		}
	}
	return n
}

func TestWipeKeyRSA(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("x"))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	pre := reflect.ValueOf(&k.Precomputed).Elem()
	// The precomputed key behind Precomputed is where most copies are: if Go
	// stops keeping it there, look again at what WipeKey must reach.
	before := nonzero(pre, map[unsafe.Pointer]bool{})
	if before < 2048/8*2 {
		t.Fatalf("only %d nonzero bytes in Precomputed: its layout changed", before)
	}
	WipeKey(k)
	if n := nonzero(pre, map[unsafe.Pointer]bool{}); n != 0 {
		t.Errorf("%d nonzero bytes left in Precomputed", n)
	}
	if k.D.Sign() != 0 || k.Primes[0].Sign() != 0 || k.Primes[1].Sign() != 0 {
		t.Error("D or a prime not zeroed")
	}
	if err := rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Errorf("public key harmed: %v", err)
	}
}

func TestWipeKeyECDSAAndEd25519(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := new([32]byte)
	ec.X.FillBytes(x[:])
	WipeKey(ec)
	if ec.D.Sign() != 0 {
		t.Error("ecdsa D not zeroed")
	}
	if y := new([32]byte); ec.X.FillBytes(y[:]) != nil && *x != *y {
		t.Error("ecdsa public key harmed")
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	WipeKey(ed)
	if !bytes.Equal(ed, make([]byte, len(ed))) {
		t.Error("ed25519 key not zeroed")
	}
}

func TestSealed(t *testing.T) {
	secret, inverse := needle(t)
	b := make([]byte, 32) // on the heap, so it can be looked at after
	for i := range b {
		b[i] = ^inverse[i]
	}
	s, err := Seal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, make([]byte, 32)) {
		t.Error("Seal left its input")
	}
	if Status().Sealing != SealNone {
		if n := countInProcess(t, secret); n != 1 {
			t.Errorf("sealed secret found %d times, want 1 (the needle)", n)
		}
	}
	var got []byte
	if err := s.Open(func(k []byte) error { got = bytes.Clone(k); return nil }); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Error("Open gave something else")
	}
	s.Destroy()
	s.Destroy()
	if err := s.Open(func([]byte) error { return nil }); err == nil {
		t.Error("Open after Destroy worked")
	}
	if _, err := Seal(nil); err == nil {
		t.Error("sealed nothing")
	}
}

// TestPlainSealerOwnsItsCopy: Seal frees what it is given, so the fallback
// must not keep that same memory, even when it came from New.
func TestPlainSealerOwnsItsCopy(t *testing.T) {
	b := New(32)
	copy(b, "a secret that has to outlive b")
	want := string(b)
	s := plain(b)
	defer s.destroy()
	if &s.(*plainSealer).b[0] == &b[0] {
		t.Fatal("the fallback keeps its input, which Seal frees")
	}
	Free(b)
	got := make([]byte, len(want))
	if err := s.open(got); err != nil || string(got) != want {
		t.Errorf("got %q, %v", got, err)
	}
}
