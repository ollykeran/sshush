//go:build linux

package e2e

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/bridge"
	"golang.org/x/sys/unix"
)

// Each transport, across the real boundary: from cold, one request, many at
// once, and the Windows agent being restarted behind it.
func TestE2E_WSL_Transports(t *testing.T) {
	for _, tr := range []string{"vsock", "mux", "exec", "auto"} {
		t.Run(tr, func(t *testing.T) {
			r := newWSLRig(t, wslRigOptions{windowsKeyComment: "by-" + tr, transport: tr})
			r.start(nil)
			if keys, _ := r.agentKeys(); !hasComment(keys, "by-"+tr) {
				t.Fatalf("keys: %v", comments(keys))
			}
			if tr != "auto" {
				r.wantTransport(tr)
			}

			var wg sync.WaitGroup
			for range 30 {
				wg.Go(func() {
					if err := listThrough(r.socketPath); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()

			if _, stderr, code := r.windows(nil, "stop"); code != 0 {
				t.Fatalf("sshush.exe stop: %s", stderr)
			}
			if listThrough(r.socketPath) == nil {
				t.Error("something answers with the agent stopped")
			}
			if _, stderr, code := r.windows(nil, "start"); code != 0 {
				t.Fatalf("sshush.exe start: %s", stderr)
			}
			if err := listThrough(r.socketPath); err != nil {
				t.Errorf("after the agent restarted: %v", err)
			}
		})
	}
}

// auto ends up on the Hyper-V socket, even when it started without.
func TestE2E_WSL_AutoMovesToVsock(t *testing.T) {
	r := newWSLRig(t, wslRigOptions{windowsKeyComment: "auto"})
	r.start(nil)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if err := listThrough(r.socketPath); err != nil {
			t.Fatal(err)
		}
		s, _ := bridge.ReadStatus(bridge.StatusPath(r.socketPath))
		if s.Transport == "vsock" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("still on %q", s.Transport)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestE2E_WSL_AutoWithoutHyperV(t *testing.T) {
	r := newWSLRig(t, wslRigOptions{windowsKeyComment: "no-hyperv", noHyperV: true})
	r.start(nil)
	if err := listThrough(r.socketPath); err != nil {
		t.Fatal(err)
	}
	r.wantTransport("mux")
}

// Without the secret there is nothing to be had from the Hyper-V socket, for
// anything in any distro.
func TestE2E_WSL_VsockNeedsTheSecret(t *testing.T) {
	r := newWSLRig(t, wslRigOptions{windowsKeyComment: "secret", transport: "vsock"})
	r.start(nil)
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: uint32(50000 + os.Getpid()%10000)}); err != nil {
		t.Fatal(err)
	}
	// The agent protocol's list request, as a client that knows nothing of
	// the challenge sends it, and enough after it to be taken for one.
	if _, err := unix.Write(fd, []byte("\x00\x00\x00\x01\x0b"+strings.Repeat("x", 100))); err != nil {
		t.Fatal(err)
	}
	tv := unix.Timeval{Sec: 15}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	b := make([]byte, 100)
	if n, err := unix.Read(fd, b); n > 0 || errors.Is(err, unix.EAGAIN) {
		t.Errorf("it answered %q, %v; want to be hung up on", b[:max(n, 0)], err)
	}
}

// sshush-wsl-relay, as 'sshush wsl setup' leaves it, with no sshush in the distro.
func TestE2E_WSL_RelayBinary(t *testing.T) {
	r := newWSLRig(t, wslRigOptions{windowsKeyComment: "the-relay"})
	src, err := os.ReadFile(filepath.Join(r.winBinDir, "sshush-wsl-relay-linux-amd64"))
	if err != nil {
		t.Fatal("the relay is not built: ", err)
	}
	bin := filepath.Join(r.dir, "sshush-wsl-relay")
	if err := os.WriteFile(bin, src, 0o755); err != nil {
		t.Fatal(err)
	}
	relay := func(verb string, args ...string) (string, error) {
		all := append([]string{verb, "--socket", r.socketPath, "--windows-sshush", filepath.Join(r.winBinDir, "sshush.exe")}, args...)
		out, err := exec.Command(bin, all...).CombinedOutput()
		return string(out), err
	}
	t.Cleanup(func() { _, _ = relay("stop") })

	// Shells that start together.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if out, err := relay("start"); err != nil || out != "export SSH_AUTH_SOCK='"+r.socketPath+"'\n" {
				t.Errorf("start: %v: %s", err, out)
			}
		})
	}
	wg.Wait()
	if keys, _ := r.agentKeys(); !hasComment(keys, "the-relay") {
		t.Errorf("keys: %v", comments(keys))
	}
	if out, err := relay("status"); err != nil || !strings.Contains(out, "relaying to Windows by ") {
		t.Errorf("status: %v: %s", err, out)
	}
	if out, err := relay("run", "--", "list"); err != nil || !strings.Contains(out, "the-relay") {
		t.Errorf("run list: %v: %s", err, out)
	}
	if out, err := relay("start", "--shell", "fish"); err != nil || !strings.HasPrefix(out, "set -gx SSH_AUTH_SOCK ") {
		t.Errorf("start again: %v: %s", err, out)
	}
	if out, err := relay("stop"); err != nil {
		t.Errorf("stop: %v: %s", err, out)
	}
	if listThrough(r.socketPath) == nil {
		t.Error("it answers after being stopped")
	}
	if out, err := relay("status"); err == nil {
		t.Errorf("status when stopped: %s", out)
	}
}

// TestE2E_WSL_Latency reports what a connection costs on each transport, new
// connections one after another as ssh-add -l makes them. It only fails on
// a transport that does not beat the one it replaces.
func TestE2E_WSL_Latency(t *testing.T) {
	if os.Getenv(wslEnv) == "" {
		t.Skipf("set %s=1 inside WSL to run the Windows interop tests", wslEnv)
	}
	mean := map[string]time.Duration{}
	for _, tr := range []string{"exec", "mux", "vsock"} {
		t.Run(tr, func(t *testing.T) {
			r := newWSLRig(t, wslRigOptions{windowsKeyComment: "latency", transport: tr})
			r.start(nil)
			_ = listThrough(r.socketPath)
			const n = 100
			start := time.Now()
			for range n {
				if err := listThrough(r.socketPath); err != nil {
					t.Fatal(err)
				}
			}
			mean[tr] = time.Since(start) / n
			t.Logf("%s: %v a connection", tr, mean[tr])
			start = time.Now()
			for range n {
				cmd := exec.Command("ssh-add", "-l")
				cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+r.socketPath)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("ssh-add -l: %v: %s", err, out)
				}
			}
			t.Logf("%s: %v an ssh-add -l", tr, time.Since(start)/n)
		})
	}
	if mean["mux"] >= mean["exec"] || mean["vsock"] >= mean["exec"] {
		t.Errorf("no faster than a process for each: %v", mean)
	}
}

func (r *wslRig) wantTransport(want string) {
	r.t.Helper()
	s, err := bridge.ReadStatus(bridge.StatusPath(r.socketPath))
	if err != nil || s.Transport != want {
		r.t.Errorf("transport %+v, %v; want %s", s, err, want)
	}
}

func listThrough(socket string) error {
	s, err := agent.Open(socket)
	if err != nil {
		return err
	}
	defer s.Close()
	_, err = s.List()
	return err
}
