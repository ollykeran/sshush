package quickunlock_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/quickunlock/quickunlocktest"
)

var id = []byte("0123456789abcdef")

func TestRoundTrip(t *testing.T) {
	for _, m := range []quickunlock.Method{quickunlock.Hello, quickunlock.TPM, quickunlock.SignIn} {
		d := quickunlocktest.New()
		e, key, err := quickunlock.Enroll(d, m, id)
		if err != nil || len(key) != 32 {
			t.Fatalf("%s: %x, %v", m, key, err)
		}
		e.Wrapped = []byte("wrapped")
		path := quickunlock.File(t.TempDir())
		if err := e.Save(path); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); bytes.Contains(data, key) {
			t.Errorf("%s: the wrapping key is in the file", m)
		}
		got, err := quickunlock.Load(path)
		if err != nil || !got.For(id) || got.For([]byte("another")) || got.For(nil) || string(got.Wrapped) != "wrapped" {
			t.Fatalf("%s: loaded %+v, %v", m, got, err)
		}
		again, err := got.Key(d)
		if err != nil || !bytes.Equal(again, key) {
			t.Errorf("%s: key %x, %v, want %x", m, again, err, key)
		}
		got.Forget(d)
		if m.Asks() {
			if _, err := got.Key(d); err == nil {
				t.Errorf("%s: the key outlived Forget", m)
			}
		}
	}
}

// Another challenge, or another key, gives another wrapping key.
func TestKeysDiffer(t *testing.T) {
	d := quickunlocktest.New()
	_, a, _ := quickunlock.Enroll(d, quickunlock.Hello, id)
	_, b, _ := quickunlock.Enroll(d, quickunlock.Hello, id)
	if bytes.Equal(a, b) {
		t.Error("enrolling again gave the same key")
	}
}

func TestEnrollFailureLeavesNoKey(t *testing.T) {
	for _, m := range []quickunlock.Method{quickunlock.Hello, quickunlock.TPM} {
		d := quickunlocktest.New()
		d.Fail = errors.New("cancelled")
		if _, _, err := quickunlock.Enroll(d, m, id); !errors.Is(err, d.Fail) {
			t.Errorf("%s: %v", m, err)
		}
		if len(d.Keys) != 0 {
			t.Errorf("%s: left %v", m, d.Keys)
		}
	}
}

func TestBest(t *testing.T) {
	d := quickunlocktest.New()
	for _, want := range []quickunlock.Method{quickunlock.Hello, quickunlock.TPM} {
		if m, err := quickunlock.Best(d); err != nil || m != want {
			t.Errorf("got %q, %v, want %q", m, err, want)
		}
		d.Missing[want] = true
	}
	if _, err := quickunlock.Best(d); !errors.Is(err, quickunlock.ErrUnavailable) {
		t.Errorf("with neither: %v", err)
	}
}

func TestLoadRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hello.bin")
	if _, err := quickunlock.Load(path); !errors.Is(err, quickunlock.ErrNone) {
		t.Errorf("no file: %v", err)
	}
	if _, err := quickunlock.Load(""); !errors.Is(err, quickunlock.ErrNone) {
		t.Errorf("no path: %v", err)
	}
	for _, bad := range []string{"", "not json", `{"version":99,"vault_id":"AAAA"}`, `{"version":1}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := quickunlock.Load(path); err == nil || errors.Is(err, quickunlock.ErrNone) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	e := quickunlock.Enrollment{Method: "telepathy"}
	if _, err := e.Key(quickunlocktest.New()); err == nil {
		t.Error("took a method there is none of")
	}
}
