package securemem

import (
	"bytes"
	"testing"
)

func TestMove(t *testing.T) {
	src := []byte("a secret")
	b := Move(src)
	if string(b) != "a secret" || !bytes.Equal(src, make([]byte, len(src))) {
		t.Fatalf("moved %q, left %q", b, src)
	}
	if len(blocks) != 1 {
		t.Errorf("%d blocks, want 1: it is on the heap", len(blocks))
	}
	Free(b[:3]) // by its start, however much of it is left
	if len(blocks) != 0 {
		t.Errorf("%d blocks after Free", len(blocks))
	}
}

func TestFreeOfOtherMemory(t *testing.T) {
	b := []byte("heap")
	Free(b)
	if !bytes.Equal(b, make([]byte, 4)) {
		t.Errorf("not zeroed: %q", b)
	}
	Free(nil)
	if New(0) != nil {
		t.Error("New(0) is something")
	}
}
