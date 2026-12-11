package vault

import (
	"encoding/pem"
	"fmt"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/securemem"
)

// This file is the vault's half of the agent seam: package agent owns the
// connection, package vault owns the extension vocabulary. The split exists
// because package agent cannot import this one — the dependency runs the other
// way.
//
// Every operation travels through the sshush-op extension, so a failure names
// its reason. Match reasons with errors.Is against the agent.Err* sentinels.
// An agent that does not implement the extension — a foreign agent, or an
// sshushd older than it — reports [agent.ErrOpUnsupported].

// AddPrivateKeyFile adds the private key at path to the vault behind s, with
// autoload controlling whether the identity is loaded again after the daemon
// restarts. The caller is responsible for having established that s is a vault
// backend; a keyring agent reports the operation unknown.
//
// The error is wrapped, so match the reason with errors.Is rather than on text.
func AddPrivateKeyFile(s *agent.Session, path string, autoload bool) error {
	payload, err := BuildAddKeyOptsPayload(path, autoload)
	if err != nil {
		return fmt.Errorf("vault: build add-key-opts payload: %w", err)
	}
	defer securemem.Free(payload)
	if _, err := s.Op(agent.OpAddKey, payload); err != nil {
		return fmt.Errorf("vault: add key to vault: %w", err)
	}
	return nil
}

// AddPrivateKeyPEM is AddPrivateKeyFile for an unencrypted OpenSSH private
// key already in memory, such as one the caller decrypted; path records where
// it came from. The caller still owns, and should zero, pemData.
func AddPrivateKeyPEM(s *agent.Session, pemData []byte, path string, autoload bool) error {
	payload := buildAddKeyOptsPayloadPEM(pemData, recordedPath(path), autoload)
	defer securemem.Free(payload)
	if _, err := s.Op(agent.OpAddKey, payload); err != nil {
		return fmt.Errorf("vault: add key to vault: %w", err)
	}
	return nil
}

// SetAutoload persists whether the identity with the given fingerprint is
// loaded automatically when the vault is unlocked.
func SetAutoload(s *agent.Session, fingerprint string, on bool) error {
	_, err := s.Op(agent.OpSetAutoload, BuildSetAutoloadPayload(fingerprint, on))
	return err
}

// SetComment persists a new comment for the identity with the given fingerprint.
func SetComment(s *agent.Session, fingerprint, comment string) error {
	_, err := s.Op(agent.OpSetComment, BuildSetCommentPayload(fingerprint, comment))
	return err
}

// SessionLoad makes a non-autoload identity visible in the running agent until
// that agent restarts.
func SessionLoad(s *agent.Session, fingerprint string) error {
	_, err := s.Op(agent.OpSessionLoad, []byte(fingerprint))
	return err
}

// SessionUnload hides an identity from the running agent for this session only,
// leaving the autoload flag stored on disk untouched.
func SessionUnload(s *agent.Session, fingerprint string) error {
	_, err := s.Op(agent.OpSessionUnload, []byte(fingerprint))
	return err
}

// Identities returns every identity in the vault behind s, whether or not it is
// loaded in this session, so a client can show and select from a vault whose
// file it cannot read. A locked vault reports [agent.ErrVaultLocked], and an
// sshushd older than the operation reports [agent.ErrOpUnknown].
func Identities(s *agent.Session) (Listing, error) {
	data, err := s.Op(agent.OpListIdentities, nil)
	if err != nil {
		return Listing{}, err
	}
	return decodeListing(data)
}

// UnlockWithRecoveryPhrase unlocks the vault behind s with its 24-word BIP-39
// recovery phrase. A vault created with --no-recovery reports
// [agent.ErrNoRecovery] rather than a wrong-phrase error.
func UnlockWithRecoveryPhrase(s *agent.Session, mnemonic string) error {
	_, err := s.Op(agent.OpUnlockRecovery, []byte(mnemonic))
	return err
}

// ChangePassphraseOp has the vault agent behind s re-encrypt its vault under
// newPass, proving the right to with cred, and make newMnemonic its recovery
// phrase ("" for none). The agent stays locked or unlocked as it was. A wrong
// credential reports [agent.ErrWrongPassphrase]; an sshushd older than the
// operation reports [agent.ErrOpUnknown].
func ChangePassphraseOp(s *agent.Session, cred Credential, newPass []byte, newMnemonic string) error {
	payload := BuildChangePassphrasePayload(cred, newPass, newMnemonic)
	defer securemem.Free(payload)
	_, err := s.Op(agent.OpChangePassphrase, payload)
	return err
}

// SetRecoveryOp has the vault agent behind s make mnemonic its recovery
// phrase, proving the right to with cred. The old phrase stops working.
func SetRecoveryOp(s *agent.Session, cred Credential, mnemonic string) error {
	payload := BuildSetRecoveryPayload(cred, mnemonic)
	defer securemem.Free(payload)
	_, err := s.Op(agent.OpSetRecovery, payload)
	return err
}

// AddPrivateKeyFileWithPassphrase is [AddPrivateKeyFile] for a key file in
// any format sshush reads, protected by a passphrase or not. An encrypted
// file is decrypted here with passphrases from ask, and a file that is not
// an OpenSSH key is converted to one, so the vault only ever receives the
// plain OpenSSH key. With ask nil an encrypted file reports an error matching
// [openssh.ErrEncryptedPrivateKey].
func AddPrivateKeyFileWithPassphrase(s *agent.Session, path string, autoload bool, ask keys.PassphraseFunc) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("vault: read key file %s: %w", path, err)
	}
	defer clear(data)
	d, err := keys.Decode(data, path, ask)
	if err != nil {
		return err
	}
	if !d.Encrypted && d.Format == keys.FormatOpenSSH {
		return AddPrivateKeyFile(s, path, autoload)
	}
	block, err := hw.MarshalPrivateKey(d.Raw, d.Comment)
	if err != nil {
		return fmt.Errorf("vault: marshal key: %w", err)
	}
	defer clear(block.Bytes)
	plain := pem.EncodeToMemory(block)
	defer clear(plain)
	return AddPrivateKeyPEM(s, plain, path, autoload)
}
