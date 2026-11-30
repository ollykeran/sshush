package tray

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestQuitHelper is not a test: it is the program the tests below stop.
func TestQuitHelper(t *testing.T) {
	if os.Getenv("SSHUSH_TEST_QUIT_HELPER") == "" {
		t.Skip("run by the tests of QuitAll")
	}
	_, _ = os.Stdout.WriteString("up\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// startHelper runs a copy of this test program as dir\name.
func startHelper(t *testing.T, dir, name string) uint32 {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-test.run=^TestQuitHelper$")
	cmd.Env = append(os.Environ(), "SSHUSH_TEST_QUIT_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if _, err := stdout.Read(make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	return uint32(cmd.Process.Pid)
}

func TestQuit_onlyOurProgramsInTheFolder(t *testing.T) {
	here := t.TempDir()
	ours := startHelper(t, here, "sshush.exe")
	startHelper(t, here, "editor.exe")
	startHelper(t, t.TempDir(), "sshush.exe")
	// As Windows names the folder, which may not be as TempDir does.
	path, err := imagePath(ours)
	if err != nil {
		t.Fatal(err)
	}
	pids, err := programsIn(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 1 || pids[ours] != "sshush.exe" {
		t.Fatalf("found %v, want only %d", pids, ours)
	}
	if !quitProcess(ours, "sshush.exe") {
		t.Error("it was not stopped")
	}
}

// An sshushd that does not listen for a stop request is terminated.
func TestQuit_terminatesWhatDoesNotAnswer(t *testing.T) {
	if !quitProcess(startHelper(t, t.TempDir(), "sshushd.exe"), "sshushd.exe") {
		t.Error("it was not stopped")
	}
}
