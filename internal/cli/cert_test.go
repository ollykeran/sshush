package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func writeCert(t *testing.T, path string, ca ssh.Signer, pub ssh.PublicKey, principal string) {
	t.Helper()
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: "alice@corp", ValidPrincipals: []string{principal},
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(c), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAdd_certificates(t *testing.T) {
	for _, mode := range []string{"vault", "another agent"} {
		t.Run(mode, func(t *testing.T) {
			var socket string
			var client sshagent.ExtendedAgent
			if mode == "vault" {
				socket, _, client = startTestVaultAgent(t, []byte("cert-test"))
			} else {
				socket, client = startTestAgent(t)
			}
			add := func(args ...string) error {
				cmd := newAddCommand()
				withConfig(cmd, &config.Config{SocketPath: socket})
				cmd.SilenceUsage, cmd.SilenceErrors = true, true
				cmd.SetArgs(args)
				return cmd.Execute()
			}
			dir := t.TempDir()
			path := writeTestKey(t, dir, "id", "k")
			data, _ := os.ReadFile(path)
			signer, _ := ssh.ParsePrivateKey(data)
			_, caKey, _ := ed25519.GenerateKey(rand.Reader)
			ca, _ := ssh.NewSignerFromKey(caKey)
			principals := func() string {
				list, err := client.List()
				if err != nil {
					t.Fatal(err)
				}
				var out []string
				for _, k := range list {
					if c := agent.CertOf(k); c != nil {
						out = append(out, c.ValidPrincipals...)
					}
				}
				return strings.Join(out, " ")
			}
			// The one beside the key comes with it.
			writeCert(t, path+"-cert.pub", ca, signer.PublicKey(), "alice")
			if err := add(path); err != nil {
				t.Fatal(err)
			}
			if got := principals(); got != "alice" {
				t.Fatalf("principals %q", got)
			}
			newer := filepath.Join(dir, "newer.pub")
			writeCert(t, newer, ca, signer.PublicKey(), "bob")
			err := add("--cert", newer)
			if mode == "vault" {
				if err != nil || principals() != "bob" {
					t.Errorf("refresh: %v, principals %q", err, principals())
				}
			} else if err == nil {
				t.Error("an agent that cannot attach one said nothing")
			}
			other := filepath.Join(dir, "other.pub")
			writeCert(t, other, ca, ca.PublicKey(), "eve")
			if err := add("--cert", other); err == nil {
				t.Error("a certificate of a key the agent lacks was taken")
			}
			if err := add("--cert", path+".pub"); err == nil {
				t.Error("a plain public key was taken for a certificate")
			}
			if err := add("--persist-constraints", path); err == nil {
				t.Error("a key with no constraints had them kept")
			}
		})
	}
}

func TestListVerbose(t *testing.T) {
	socket, _, client := startTestVaultAgent(t, []byte("cert-test"))
	s, err := agent.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	if err := client.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "k"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "c.pub")
	writeCert(t, path, signer, signer.PublicKey(), "alice")
	cert, err := agent.ReadCertificate(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List()
	var out bytes.Buffer
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	if err := listVerboseTo(list, map[string][]string{fp: {"github.com"}}, nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{fp, "Key ID: alice@corp", "Principals: alice", "expires in", "Only for: github.com"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is not in:\n%s", want, out.String())
		}
	}
}
