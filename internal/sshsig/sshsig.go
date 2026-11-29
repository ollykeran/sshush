// Package sshsig signs messages as 'ssh-keygen -Y sign' does, with a key the
// agent has. It is what git runs through sshush-sign.
package sshsig

import (
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Namespace is the only one sshush-sign signs for: a signature for git is good
// for nothing else.
const Namespace = "git"

const hashAlgorithm = "sha512"

// Signer signs with the keys it has, as the agent does.
type Signer interface {
	SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error)
}

// Sign signs the message with key, for namespace, and returns the signature
// armored.
func Sign(s Signer, key ssh.PublicKey, namespace string, message io.Reader) ([]byte, error) {
	if namespace != Namespace {
		return nil, fmt.Errorf("sshush-sign signs for the namespace %q only, not %q", Namespace, namespace)
	}
	h := sha512.New()
	if _, err := io.Copy(h, message); err != nil {
		return nil, err
	}
	var flags sshagent.SignatureFlags
	if t := key.Type(); t == ssh.KeyAlgoRSA || t == ssh.CertAlgoRSAv01 {
		flags = sshagent.SignatureFlagRsaSha512 // SHA-1 is not good enough here
	}
	sig, err := s.SignWithFlags(key, agent.SSHSigData(namespace, hashAlgorithm, h.Sum(nil)), flags)
	if err != nil {
		return nil, err
	}
	blob := append([]byte("SSHSIG"), ssh.Marshal(struct {
		Version                            uint32
		Key                                []byte
		Namespace, Reserved, HashAlgorithm string
		Signature                          []byte
	}{1, key.Marshal(), namespace, "", hashAlgorithm, ssh.Marshal(sig)})...)
	return armor(blob), nil
}

func armor(blob []byte) []byte {
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for s := base64.StdEncoding.EncodeToString(blob); s != ""; {
		n := min(len(s), 70)
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString("-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

// PublicKey is the key in the file at path: a public key, or a private one
// whose public half can be read without its passphrase.
func PublicKey(path string) (ssh.PublicKey, error) {
	for _, p := range []string{path, path + ".pub"} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if pub, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
			return pub, nil
		}
	}
	info, err := keys.ReadPublic(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return info.PublicKey, nil
}

// operation is what -Y in args asks for, or "".
func operation(args []string) string {
	for i, a := range args {
		if a == "-Y" && i+1 < len(args) {
			return args[i+1]
		}
		if rest, ok := strings.CutPrefix(a, "-Y"); ok && rest != "" {
			return rest
		}
	}
	return ""
}

// signArgs are the arguments of -Y sign.
type signArgs struct{ namespace, key, file string }

func parseSign(args []string) (signArgs, error) {
	var a signArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) < 2 || arg[0] != '-' {
			if a.file != "" {
				return a, errors.New("sshush-sign signs one file at a time")
			}
			a.file = arg
			continue
		}
		flag, value := arg[:2], arg[2:]
		switch flag {
		case "-U", "-q":
			continue // the key is always the agent's
		case "-Y", "-n", "-f":
		default:
			return a, fmt.Errorf("sshush-sign does not know %s", arg)
		}
		if value == "" {
			if i++; i >= len(args) {
				return a, fmt.Errorf("%s needs a value", flag)
			}
			value = args[i]
		}
		switch flag {
		case "-n":
			a.namespace = value
		case "-f":
			a.key = value
		}
	}
	if a.key == "" || a.namespace == "" {
		return a, errors.New("usage: sshush-sign -Y sign -n git -f key [file]")
	}
	return a, nil
}

// Streams are a program's.
type Streams struct {
	In       io.Reader
	Out, Err io.Writer
}

// Run is sshush-sign: it signs with the agent that open connects to, and has
// ssh-keygen do all else that is asked of a gpg.ssh.program, such as verify.
func Run(args []string, st Streams, open func() (*agent.Session, error)) error {
	switch operation(args) {
	case "sign":
	case "":
		return errors.New("usage: sshush-sign -Y sign -n git -f key [file]\n\nIt is what git runs as gpg.ssh.program; 'sshush git signing setup' has it do so")
	default:
		return keygen(args, st)
	}
	a, err := parseSign(args)
	if err != nil {
		return err
	}
	key, err := PublicKey(a.key)
	if err != nil {
		return err
	}
	in := st.In
	if a.file != "" && a.file != "-" {
		f, err := os.Open(a.file)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	s, err := open()
	if err != nil {
		return fmt.Errorf("the agent is not running; start it with 'sshush start': %w", err)
	}
	defer s.Close()
	sig, err := Sign(s, key, a.namespace, in)
	if err != nil {
		if a.namespace == Namespace && !holds(s, key) {
			return fmt.Errorf("the agent does not have the key %s; unlock the agent, or add the key with 'sshush add'", ssh.FingerprintSHA256(key))
		}
		return err
	}
	if a.file == "" || a.file == "-" {
		_, err = st.Out.Write(sig)
		return err
	}
	return os.WriteFile(a.file+".sig", sig, 0o600)
}

func holds(s *agent.Session, key ssh.PublicKey) bool {
	list, err := s.List()
	if err != nil {
		return false
	}
	for _, k := range list {
		if string(k.Blob) == string(key.Marshal()) {
			return true
		}
	}
	return false
}

// Keygen is OpenSSH's ssh-keygen, on Windows the one that comes with it where
// there is one: Git's cannot use the agent's pipe.
func Keygen() (string, error) {
	if goruntime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		p := filepath.Join(root, "System32", "OpenSSH", "ssh-keygen.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return "", errors.New("ssh-keygen, which verifies signatures, is not installed")
	}
	return p, nil
}

func keygen(args []string, st Streams) error {
	p, err := Keygen()
	if err != nil {
		return err
	}
	cmd := exec.Command(p, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = st.In, st.Out, st.Err
	return cmd.Run()
}
