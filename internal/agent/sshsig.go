package agent

import (
	"bytes"

	ssh "golang.org/x/crypto/ssh"
)

// sshsigMagic is what the data behind a signature of 'ssh-keygen -Y sign'
// starts with. No login's does.
var sshsigMagic = []byte("SSHSIG")

// SSHSigData is what is signed to sign a message for namespace, as
// 'ssh-keygen -Y sign' does. hash is the message's, by the algorithm named.
func SSHSigData(namespace, hashAlgorithm string, hash []byte) []byte {
	return append(bytes.Clone(sshsigMagic), ssh.Marshal(struct {
		Namespace, Reserved, HashAlgorithm string
		Hash                               []byte
	}{namespace, "", hashAlgorithm, hash})...)
}

// sshsigNamespace is what the signature over data is for, when data is a
// message to sign rather than a login.
func sshsigNamespace(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, sshsigMagic)
	if !ok {
		return "", false
	}
	var m struct {
		Namespace, Reserved, HashAlgorithm string
		Hash                               []byte
	}
	if ssh.Unmarshal(rest, &m) != nil || m.Namespace == "" || len(m.Namespace) > 128 {
		return "", false
	}
	return m.Namespace, true
}
