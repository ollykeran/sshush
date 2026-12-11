package memscan

import (
	"crypto/rand"
	"errors"
	"os"
	"runtime"
	"testing"
)

func TestScanFindsANeedleInThisProcess(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	counts, err := Scan(os.Getpid(), []Needle{{"secret", secret}})
	if errors.Is(err, ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	// The secret is at least in secret itself and in the needle list.
	if counts["secret"] < 1 {
		t.Errorf("secret found %d times", counts["secret"])
	}
	runtime.KeepAlive(secret)
}

func TestCountInAcrossChunks(t *testing.T) {
	needle := []byte("needle")
	data := []byte("xxneedlexxneedle")
	if n := countIn(data, needle, true, 0); n != 2 {
		t.Errorf("first chunk: %d, want 2", n)
	}
	// After the first chunk, a match within the overlap was already counted.
	if n := countIn(data, needle, false, 8); n != 1 {
		t.Errorf("later chunk: %d, want 1", n)
	}
}

func TestScanRegionCountsOnceAcrossTheBoundary(t *testing.T) {
	needle := []byte("0123456789")
	mem := make([]byte, 2*chunk+100)
	// One straddles the first chunk boundary, one sits in the overlap.
	copy(mem[chunk-3:], needle)
	copy(mem[2*chunk+20:], needle)
	read := func(off uint64, buf []byte) (int, error) { return copy(buf, mem[off:]), nil }
	counts := map[string]int{"n": 0}
	scanRegion(read, 0, uint64(len(mem)), len(needle), []Needle{{"n", needle}}, counts)
	if counts["n"] != 2 {
		t.Errorf("found %d, want 2", counts["n"])
	}
}
