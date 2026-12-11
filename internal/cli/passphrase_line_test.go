package cli

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadSecretLine(t *testing.T) {
	long := strings.Repeat("x", 10000) // longer than bufio's buffer
	r := bufio.NewReaderSize(strings.NewReader("one\r\n"+long+"\nlast"), 16)
	for _, want := range []string{"one\r\n", long + "\n"} {
		got, err := readSecretLine(r)
		if err != nil || string(got) != want {
			t.Fatalf("got %d bytes (%v), want %d", len(got), err, len(want))
		}
		ClearBytes(got)
	}
	if _, err := readSecretLine(r); err == nil {
		t.Error("a line with no newline before the end: want an error, as ReadString gives")
	}
}
