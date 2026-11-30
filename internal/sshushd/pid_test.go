package sshushd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadPidFile_range(t *testing.T) {
	for text, want := range map[string]int{
		"1234\n": 1234, "2147483647": 2147483647,
		"0": 0, "-1": 0, "-1234": 0, "2147483648": 0, "4294967297": 0, "18446744073709551617": 0, "": 0, "x": 0,
	} {
		path := filepath.Join(t.TempDir(), "pid")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if pid, err := readPidFile(path); pid != want || (err == nil) != (want != 0) {
			t.Errorf("%q: %d, %v", text, pid, err)
		}
	}
}
