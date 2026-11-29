package e2e

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/hw/hwemu"
	"github.com/ollykeran/sshush/internal/transport"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// buildHWEmu builds sshush and sshushd with emulated devices.
func buildHWEmu(t *testing.T) string {
	t.Helper()
	root, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"sshush", "sshushd"} {
		cmd := exec.Command("go", "build", "-tags", "hwemu", "-o", filepath.Join(dir, exeName(name)), "./cmd/"+name)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("no Go toolchain to build with the hwemu tag: %v\n%s", err, out)
		}
	}
	return dir
}

// login signs in to a server that knows only the key pub, with the agent.
func login(t *testing.T, socket string, pub ssh.PublicKey) error {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(nil)
	host, _ := ssh.NewSignerFromKey(hostKey)
	server := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) != string(pub.Marshal()) {
			return nil, fmt.Errorf("another key")
		}
		return nil, nil
	}}
	server.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			if _, chans, reqs, err := ssh.NewServerConn(c, server); err == nil {
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "")
				}
			}
		}
	}()
	conn, err := transport.Dial(socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "me", Timeout: 10 * time.Second,
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(sshagent.NewClient(conn).Signers)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey())})
	if err == nil {
		client.Close()
	}
	return err
}

func TestE2E_HardwareKeys(t *testing.T) {
	bin := buildHWEmu(t)
	dir := e2eWorkDir(t)
	devices := t.TempDir()
	t.Setenv("SSHUSH_HWEMU_DIR", devices)
	d := &hwemu.Device{Dir: devices}
	thumb, err := d.Insert("CN=Me", elliptic.P256())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"keys", "vault"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(dir, mode)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			socket := e2eAgentAddress(t, dir)
			vault := ""
			if mode == "vault" {
				vault = filepath.Join(dir, "vault.json")
			}
			var paths []string
			for _, args := range [][]string{{"ed25519-sk", "--resident"}, {"ecdsa-sk", "--verify-required"}, {"ecdsa-tpm", "--pin"}, {"rsa-tpm"}} {
				path := filepath.Join(dir, "id_"+args[0])
				config := writeE2EConfig(t, dir, socket, vault, []string{filepath.Join(dir, "none")})
				cmd := append(append([]string{"create"}, args...), "-o", path, "-C", args[0])
				if stdout, stderr, code := runSSHush(t, bin, config, dir, nil, cmd...); code != 0 || !strings.Contains(stdout+stderr, "backed up") {
					t.Fatalf("%v: exit %d\n%s%s", cmd, code, stdout, stderr)
				}
				paths = append(paths, path)
			}
			list := paths
			if mode == "vault" {
				list = nil
			}
			config := writeE2EConfig(t, dir, socket, vault, list)
			f, err := os.OpenFile(config, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(f, "\n[[hardware]]\nkind = \"cng-cert\"\nthumbprint = %q\n", thumb)
			f.Close()
			stopDaemonsAtCleanup(t, bin, config, dir)
			run := func(stdin string, args ...string) string {
				t.Helper()
				stdout, stderr, code := runSSHush(t, bin, config, dir, strings.NewReader(stdin), args...)
				if code != 0 {
					t.Fatalf("%v: exit %d\n%s%s", args, code, stdout, stderr)
				}
				return stdout
			}
			const pass = "e2epassthatalwaysmeetspasswordrequirementsA1!\n"
			if mode == "vault" {
				run(pass+pass, "vault", "init", "--no-recovery")
			}
			run(pass, "start")
			if mode == "vault" {
				for _, p := range paths {
					run("", "add", p)
				}
				run("", "lock")
				run(pass, "unlock")
			}
			conn, err := transport.Dial(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			keys, err := sshagent.NewClient(conn).List()
			if err != nil || len(keys) != 5 {
				t.Fatalf("%v %v", keys, err)
			}
			for _, k := range keys {
				pub, err := ssh.ParsePublicKey(k.Blob)
				if err != nil {
					t.Fatal(err)
				}
				if err := login(t, socket, pub); err != nil {
					t.Errorf("sign in with %s (%s): %v", k.Comment, k.Type(), err)
				}
			}
			out := run("", "list", "-v")
			for _, want := range []string{"security key, requires touch\n", "security key, requires touch and PIN", "TPM, requires PIN", "smartcard"} {
				if !strings.Contains(strings.ReplaceAll(out, "\r", ""), strings.TrimSuffix(want, "\n")) {
					t.Errorf("list -v does not say %q:\n%s", want, out)
				}
			}
			if out := run("", "hardware"); !strings.Contains(out, thumb) {
				t.Errorf("hardware does not list the card:\n%s", out)
			}
			if mode == "vault" {
				return
			}
			run("", "hardware", "delete", "--yes", paths[2])
			if _, err := os.Stat(paths[2]); !os.IsNotExist(err) {
				t.Error("the deleted key's file is still there")
			}
			pub, _ := ssh.ParsePublicKey(keys[2].Blob)
			for _, k := range keys {
				if k.Comment == "ecdsa-tpm" {
					pub, _ = ssh.ParsePublicKey(k.Blob)
				}
			}
			if err := login(t, socket, pub); err == nil {
				t.Error("signed in with a key that was deleted")
			}
		})
	}
}
