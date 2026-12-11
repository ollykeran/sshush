package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"

	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securewire"
	"github.com/ollykeran/sshush/internal/transport"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Requests that carry a secret (a passphrase, a recovery phrase, a private
// key) are not sent through x/crypto's agent client, which builds each one
// with ssh.Marshal and copies it again to frame it, all on the heap and
// none of it cleared. They are laid out in secure memory instead
// (securewire), written, and freed.
//
// They go over a connection of their own, as addSK's do: the client
// pipelines requests over the Session's connection, with a goroutine that
// reads every reply, so nothing else may write to it. The agent tells
// clients apart by the process at the other end, which is the same on both.

// dial opens another connection to the agent.
func (s *Session) dial() (net.Conn, error) {
	if s.redial != nil {
		return s.redial()
	}
	conn, err := transport.Dial(s.socketPath)
	if err != nil {
		return nil, fmt.Errorf("agent: dial socket %s: %w", s.socketPath, err)
	}
	return conn, nil
}

// maxReply is the longest reply read, as x/crypto's client allows.
const maxReply = 16 << 20

// callSecret sends req, a whole message from securewire.Frame, on a new
// connection, frees it, and returns the agent's reply.
func (s *Session) callSecret(req []byte) ([]byte, error) {
	defer securemem.Free(req)
	conn, err := s.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("agent: client error: %w", err)
	}
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, fmt.Errorf("agent: client error: %w", err)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxReply {
		return nil, errors.New("agent: client error: response too large")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("agent: client error: %w", err)
	}
	return reply, nil
}

// errFailure is what x/crypto's client reports for a request the agent
// refused.
var errFailure = errors.New("agent: failure")

// callSecretOK is callSecret for a request answered by success or failure.
func (s *Session) callSecretOK(req []byte) error {
	reply, err := s.callSecret(req)
	if err != nil {
		return err
	}
	if len(reply) == 0 || reply[0] != msgSuccess {
		return errFailure
	}
	return nil
}

// opSecret is [Session.Op] for one of secretOps.
func (s *Session) opSecret(op byte, payload []byte) ([]byte, error) {
	reply, err := s.callSecret(securewire.Frame(
		securewire.Byte(msgExtension),
		securewire.Text(ExtensionOp),
		securewire.Byte(opVersion), securewire.Byte(op), securewire.Raw(payload), // the rest: no length
	))
	switch {
	case err != nil:
		return nil, fmt.Errorf("agent: op %d: %w", op, err)
	case len(reply) == 0:
		return nil, fmt.Errorf("agent: op %d: agent: failure; empty response", op)
	case reply[0] == msgFailure:
		return nil, ErrOpUnsupported
	case reply[0] == msgExtensionFailure:
		return nil, fmt.Errorf("agent: op %d: agent: generic extension failure", op)
	}
	return DecodeOpResponse(reply)
}

// lockSecret is SSH_AGENTC_LOCK (or UNLOCK) with passphrase, for an agent
// without [ExtensionOp].
func (s *Session) lockSecret(msg byte, passphrase []byte) error {
	return s.callSecretOK(securewire.Frame(securewire.Byte(msg), securewire.String(passphrase)))
}

// addSecret adds a software key as x/crypto's client would (client.Add),
// and reports whether it was of a type it knows; any other is the client's.
func (s *Session) addSecret(key sshagent.AddedKey) (handled bool, err error) {
	var priv []securewire.Field
	var pub ssh.PublicKey
	switch k := key.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 {
			return true, fmt.Errorf("agent: unsupported RSA key with %d primes", len(k.Primes))
		}
		k.Precompute()
		pub, err = ssh.NewPublicKey(&k.PublicKey)
		head := []securewire.Field{securewire.Text(ssh.KeyAlgoRSA), securewire.MPInt(k.N), securewire.MPInt(big.NewInt(int64(k.E)))}
		priv = []securewire.Field{securewire.MPInt(k.D), securewire.MPInt(k.Precomputed.Qinv), securewire.MPInt(k.Primes[0]), securewire.MPInt(k.Primes[1])}
		if key.Certificate == nil {
			priv = append(head, priv...)
		}
	case *ecdsa.PrivateKey:
		var point []byte
		if point, err = k.PublicKey.Bytes(); err != nil {
			return true, err
		}
		pub, err = ssh.NewPublicKey(&k.PublicKey)
		nistID := fmt.Sprintf("nistp%d", k.Params().BitSize)
		priv = []securewire.Field{securewire.MPInt(k.D)}
		if key.Certificate == nil {
			priv = append([]securewire.Field{securewire.Text("ecdsa-sha2-" + nistID), securewire.Text(nistID), securewire.String(point)}, priv...)
		}
	case ed25519.PrivateKey:
		return s.addEd25519(key, k)
	case *ed25519.PrivateKey:
		return s.addEd25519(key, *k)
	default:
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, s.sendAdd(key, pub, priv)
}

func (s *Session) addEd25519(key sshagent.AddedKey, k ed25519.PrivateKey) (bool, error) {
	if len(k) != ed25519.PrivateKeySize {
		return true, fmt.Errorf("agent: bad ED25519 key size: %d", len(k))
	}
	pub, err := ssh.NewPublicKey(ed25519.PublicKey(k[32:]))
	if err != nil {
		return true, err
	}
	priv := []securewire.Field{securewire.String(k[32:]), securewire.String(k)}
	if key.Certificate == nil {
		priv = append([]securewire.Field{securewire.Text(ssh.KeyAlgoED25519)}, priv...)
	}
	return true, s.sendAdd(key, pub, priv)
}

// sendAdd sends the request to add key, whose fields after the message type
// are fields (for a certificate, those after it), and whose public key is
// pub.
func (s *Session) sendAdd(key sshagent.AddedKey, pub ssh.PublicKey, fields []securewire.Field) error {
	msg := []securewire.Field{securewire.Byte(msgAdd)}
	if cert := key.Certificate; cert != nil {
		if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
			return errors.New("agent: signer and cert have different public key")
		}
		msg = append(msg, securewire.Text(cert.Type()), securewire.String(cert.Marshal()))
	}
	msg = append(msg, fields...)
	msg = append(msg, securewire.Text(key.Comment))
	constrained := false
	if key.LifetimeSecs != 0 {
		msg = append(msg, securewire.Byte(constrainLifetime), securewire.Uint32(key.LifetimeSecs))
		constrained = true
	}
	if key.ConfirmBeforeUse {
		msg = append(msg, securewire.Byte(constrainConfirm))
		constrained = true
	}
	for _, ext := range key.ConstraintExtensions {
		msg = append(msg, securewire.Byte(constrainExtension), securewire.Text(ext.ExtensionName), securewire.String(ext.ExtensionDetails))
		constrained = true
	}
	if constrained {
		msg[0] = securewire.Byte(msgAddConstrained)
	}
	return s.callSecretOK(securewire.Frame(msg...))
}
