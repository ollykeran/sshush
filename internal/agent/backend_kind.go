package agent

import (
	"errors"
	"fmt"

	"github.com/ollykeran/sshush/internal/transport"
)

// Backend describes the agent implementation behind a [Session].
type Backend struct {
	// Mode is "vault" or "keys".
	Mode string
	// VaultLocked reports whether the vault is locked. It is meaningful only
	// when Mode is "vault".
	VaultLocked bool
	// SpeaksOps reports whether the agent implements [ExtensionOp]. It is false
	// for an agent sshush does not own — a real ssh-agent, 1Password — and for
	// an sshushd older than the extension. Mode is "keys" in both cases, so a
	// caller that needs a vault uses this to tell "wrong backend" from "restart
	// your daemon".
	SpeaksOps bool
}

// Version returns the version of the sshushd behind the Session. One too old
// to say reports [ErrOpUnknown], and another program's agent
// [ErrOpUnsupported].
func (s *Session) Version() (string, error) {
	data, err := s.Op(OpVersion, nil)
	return string(data), err
}

// Server identifies the process serving the Session's connection, where that
// can be told (see [transport.ServerOf]).
func (s *Session) Server() transport.Peer { return transport.ServerOf(s.conn) }

// Backend reports whether the agent is a vault backend or a plain keyring, and
// for a vault whether it is currently locked, in one round-trip on this
// Session's connection.
//
// A vault answers the vault-locked op. An sshush keyring agent reports that op
// unknown, because it has no vault. Anything else does not implement
// [ExtensionOp] at all and is treated as a keyring with SpeaksOps false.
func (s *Session) Backend() (Backend, error) {
	data, err := s.Op(OpVaultLocked, nil)
	switch {
	case err == nil:
		return Backend{Mode: "vault", VaultLocked: len(data) == 1 && data[0] == 1, SpeaksOps: true}, nil
	case errors.Is(err, ErrOpUnknown):
		return Backend{Mode: "keys", SpeaksOps: true}, nil
	case errors.Is(err, ErrOpUnsupported):
		return Backend{Mode: "keys"}, nil
	default:
		return Backend{}, fmt.Errorf("agent: probe backend: %w", err)
	}
}
