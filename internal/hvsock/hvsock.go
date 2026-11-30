// Package hvsock connects a WSL distro to the agent on Windows with a Hyper-V
// socket, which a program in the distro sees as a vsock. Nothing has to be
// started on either side for a connection.
//
// Windows does not say who in the WSL virtual machine connects, so two things
// keep others out. The listener is bound to the ID of the machine that runs
// this user's distros, never to a wildcard, and whoever connects must prove
// that it knows a secret. The secret is made anew each time the agent starts,
// and is in a file only this user can read: a program in WSL gets it by
// running sshush.exe, as this user, which prints it.
//
// The two sides prove to each other that they know the secret, so a client
// cannot be fooled into sending a passphrase to something else that listens
// on the port.
package hvsock

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/secfile"
)

// infoFile is the name of the file that says how to connect.
const infoFile = "hvsock.json"

// Info is what it takes to connect.
type Info struct {
	Port   uint32 `json:"port"`
	Secret string `json:"secret"` // in hex
	// Socket is the pipe of the agent that listens.
	Socket string `json:"socket"`
}

// secret is Info.Secret decoded.
func (i Info) secret() ([]byte, error) {
	s, err := hex.DecodeString(i.Secret)
	if err != nil || len(s) != nonceSize {
		return nil, errors.New("hvsock: the secret is not one")
	}
	return s, nil
}

// InfoPath is the info file in dir, the directory of the agent's config.
func InfoPath(dir string) string { return filepath.Join(dir, infoFile) }

func newInfo(socket string, port uint32) (Info, error) {
	var s [nonceSize]byte
	if _, err := rand.Read(s[:]); err != nil {
		return Info{}, fmt.Errorf("hvsock: secret: %w", err)
	}
	return Info{Port: port, Secret: hex.EncodeToString(s[:]), Socket: socket}, nil
}

// write writes the info file.
func (i Info) write(path string) error {
	data, err := json.Marshal(i)
	if err != nil {
		return err
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	return secfile.WriteFile(path, data)
}

// ReadInfo reads the info file at path, of the agent that serves socket.
func ReadInfo(path, socket string) (Info, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Info{}, err
	}
	i, err := ParseInfo(data)
	if err == nil && i.Socket != socket {
		err = fmt.Errorf("hvsock: the agent that listens serves %s", i.Socket)
	}
	return i, err
}

// ParseInfo reads what the info file holds.
func ParseInfo(data []byte) (Info, error) {
	var i Info
	if err := json.Unmarshal(data, &i); err != nil {
		return Info{}, fmt.Errorf("hvsock: info: %w", err)
	}
	if _, err := i.secret(); err != nil || i.Port == 0 {
		return Info{}, errors.New("hvsock: info is incomplete")
	}
	return i, nil
}

// removeIfOurs removes the info file unless another agent has since written
// its own.
func removeIfOurs(path string, i Info) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if got, err := ParseInfo(data); err == nil && got == i {
		_ = os.Remove(path)
	}
}

const (
	nonceSize = 32
	magic     = "sshush-hv1\n"
)

func proof(secret []byte, who string, clientNonce, serverNonce []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(magic))
	h.Write([]byte(who))
	h.Write(clientNonce)
	h.Write(serverNonce)
	return h.Sum(nil)
}

var errProof = errors.New("hvsock: the other side does not know the secret")

// ClientHandshake is the client's half of the challenge. Nothing may be sent
// on rw unless it returns nil.
func ClientHandshake(rw io.ReadWriter, i Info) error {
	secret, err := i.secret()
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if _, err := rw.Write(append([]byte(magic), nonce...)); err != nil {
		return err
	}
	var reply [nonceSize + sha256.Size]byte
	if _, err := io.ReadFull(rw, reply[:]); err != nil {
		return fmt.Errorf("hvsock: handshake: %w", err)
	}
	serverNonce := reply[:nonceSize]
	if !hmac.Equal(reply[nonceSize:], proof(secret, "server", nonce, serverNonce)) {
		return errProof
	}
	_, err = rw.Write(proof(secret, "client", nonce, serverNonce))
	return err
}

// ServerHandshake is the server's half. Nothing may be served on rw unless it
// returns nil.
func ServerHandshake(rw io.ReadWriter, i Info) error {
	secret, err := i.secret()
	if err != nil {
		return err
	}
	var first [len(magic) + nonceSize]byte
	if _, err := io.ReadFull(rw, first[:]); err != nil {
		return fmt.Errorf("hvsock: handshake: %w", err)
	}
	if string(first[:len(magic)]) != magic {
		return errors.New("hvsock: not an sshush client")
	}
	clientNonce := first[len(magic):]
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	reply := append([]byte{}, nonce...)
	reply = append(reply, proof(secret, "server", clientNonce, nonce)...)
	if _, err := rw.Write(reply); err != nil {
		return err
	}
	var got [sha256.Size]byte
	if _, err := io.ReadFull(rw, got[:]); err != nil {
		return fmt.Errorf("hvsock: handshake: %w", err)
	}
	if !hmac.Equal(got[:], proof(secret, "client", clientNonce, nonce)) {
		return errProof
	}
	return nil
}
