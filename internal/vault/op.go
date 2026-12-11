package vault

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/openssh"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// This file serves agent.ExtensionOp, the wrapped operation extension that lets
// a failure carry its reason. The legacy per-operation extensions in agent.go
// stay exactly as they were, so an older sshush still works against this daemon.
//
// Payload formats are shared with the legacy extensions: an op request body is
// byte-for-byte what the matching legacy extension would receive.

// statusForError maps this package's sentinels onto wire statuses. Anything
// unrecognised becomes StatusInternal rather than leaking an error string.
func statusForError(err error) byte {
	switch {
	case err == nil:
		return agent.StatusOK
	case errors.Is(err, errLocked), errors.Is(err, errAgentLocked):
		return agent.StatusLocked
	case errors.Is(err, errKeyNotFound):
		return agent.StatusNotFound
	case errors.Is(err, errNoRecovery):
		return agent.StatusNoRecovery
	case errors.Is(err, errWrongPassphrase):
		return agent.StatusWrongPassphrase
	case errors.Is(err, errAgentNotLocked):
		return agent.StatusNotLocked
	case errors.Is(err, ErrOtherVault):
		return agent.StatusOtherVault
	case errors.Is(err, ErrWeakPassphrase), errors.Is(err, ErrBadMnemonic), errors.Is(err, ErrNotVault):
		return agent.StatusBadRequest
	default:
		return agent.StatusInternal
	}
}

// resultFor turns an operation's error into the response body it should send.
func resultFor(err error) []byte {
	if err == nil {
		return agent.OKResponse()
	}
	return agent.EncodeOpResponse(statusForError(err), nil)
}

// handleOp dispatches an agent.ExtensionOp request. It never returns an error:
// the reason lives in the response body, which is the whole point.
func (a *VaultAgent) handleOp(contents []byte) []byte {
	op, payload, err := agent.DecodeOpRequest(contents)
	if err != nil {
		return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
	}

	switch op {
	case agent.OpVaultLocked:
		a.mu.RLock()
		locked := a.masterKey == nil
		a.mu.RUnlock()
		data := []byte{0}
		if locked {
			data = []byte{1}
		}
		return agent.EncodeOpResponse(agent.StatusOK, data)

	case agent.OpLock:
		return resultFor(a.Lock(nil))

	case agent.OpUnlock:
		return resultFor(a.Unlock(payload))

	case agent.OpUnlockRecovery:
		mnemonic := strings.Join(strings.Fields(strings.TrimSpace(string(payload))), " ")
		return resultFor(a.UnlockWithRecovery(mnemonic))

	case agent.OpSessionLoad:
		fp := strings.TrimSpace(string(payload))
		if fp == "" {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.sessionLoad(fp))

	case agent.OpSessionUnload:
		fp := strings.TrimSpace(string(payload))
		if fp == "" {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.sessionUnload(fp))

	case agent.OpSetAutoload:
		fp, on, perr := parseSetAutoloadPayload(payload)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.setIdentityAutoload(fp, on))

	case agent.OpSetComment:
		fp, comment, perr := parseSetCommentPayload(payload)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.setIdentityComment(fp, comment))

	case agent.OpAddKey:
		pemData, autoload, keyFilepath, perr := splitAddKeyOptsPayload(payload)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		k, perr := newKeyFromPEM(pemData)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		defer k.free()
		return resultFor(a.addNew(k, sshagent.AddedKey{}, nil, autoload, keyFilepath))

	case agent.OpListIdentities:
		listing, lerr := a.listing()
		if lerr != nil {
			return resultFor(lerr)
		}
		return agent.EncodeOpResponse(agent.StatusOK, encodeListing(listing))

	case agent.OpChangePassphrase:
		defer clear(payload)
		cred, newPass, mnemonic, perr := parseChangePassphrasePayload(payload)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.changePassphrase(cred, newPass, mnemonic))

	case agent.OpWrapMasterKey:
		defer clear(payload)
		return a.wrapMasterKeyOp(payload)

	case agent.OpUnlockWrapped:
		defer clear(payload)
		return a.unlockWrappedOp(payload)

	case agent.OpRotateKey:
		return a.rotateOp(payload)

	case agent.OpMergeVault:
		return resultFor(a.merge(payload))

	case agent.OpSetRecovery:
		defer clear(payload)
		cred, mnemonic, perr := parseSetRecoveryPayload(payload)
		if perr != nil {
			return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
		}
		return resultFor(a.setRecovery(cred, mnemonic))

	default:
		return agent.EncodeOpResponse(agent.StatusUnsupportedOp, nil)
	}
}

// DescribeOp implements [agent.OpDescriber]: the key an operation is about,
// when it is one of the vault's or is being added to it.
func (a *VaultAgent) DescribeOp(op byte, payload []byte) (fp, comment string) {
	switch op {
	case agent.OpAddKey:
		pemData, _, _, err := splitAddKeyOptsPayload(payload)
		if err != nil {
			return "", ""
		}
		k, err := newKeyFromPEM(pemData)
		if err != nil {
			return "", ""
		}
		k.free()
		return fingerprint(k.pub), k.comment
	case agent.OpSessionLoad, agent.OpSessionUnload:
		fp = strings.TrimSpace(string(payload))
	case agent.OpSetAutoload:
		fp, _, _ = parseSetAutoloadPayload(payload)
	case agent.OpSetComment:
		fp, _, _ = parseSetCommentPayload(payload)
	}
	if fp == "" {
		return "", ""
	}
	// Not from List, which leaves out what is not loaded. A locked vault does
	// not say what it holds here either.
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return "", ""
	}
	for _, id := range a.store.AllIdentities() {
		if id.Fingerprint == fp {
			return fp, id.Comment
		}
	}
	return "", ""
}

var _ agent.OpDescriber = (*VaultAgent)(nil)

// parseSetAutoloadPayload parses the vault-set-autoload body:
// 4-byte big-endian fingerprint length, fingerprint, 1 byte autoload flag.
func parseSetAutoloadPayload(contents []byte) (fingerprint string, autoload bool, err error) {
	if len(contents) < 5 {
		return "", false, fmt.Errorf("vault: set-autoload: payload too short (%d bytes)", len(contents))
	}
	fpLen64 := binary.BigEndian.Uint32(contents[:4])
	if int(fpLen64)+5 != len(contents) {
		return "", false, fmt.Errorf("vault: set-autoload: fingerprint length %d does not match payload size", fpLen64)
	}
	fpLen := int(fpLen64)
	flag := contents[4+fpLen]
	if flag != 0 && flag != 1 {
		return "", false, fmt.Errorf("vault: set-autoload: invalid flag byte %d", flag)
	}
	return string(contents[4 : 4+fpLen]), flag == 1, nil
}

// parseSetCommentPayload parses the vault-set-comment body: 4-byte big-endian
// fingerprint length, fingerprint, 4-byte big-endian comment length, comment.
func parseSetCommentPayload(contents []byte) (fingerprint, comment string, err error) {
	if len(contents) < 8 {
		return "", "", fmt.Errorf("vault: set-comment: payload too short (%d bytes)", len(contents))
	}
	fpLen := int(binary.BigEndian.Uint32(contents[:4]))
	if 8+fpLen > len(contents) {
		return "", "", fmt.Errorf("vault: set-comment: fingerprint length %d exceeds payload", fpLen)
	}
	fingerprint = string(contents[4 : 4+fpLen])
	commentOffset := 4 + fpLen
	commentLen := int(binary.BigEndian.Uint32(contents[commentOffset : commentOffset+4]))
	if commentOffset+4+commentLen != len(contents) {
		return "", "", fmt.Errorf("vault: set-comment: comment length %d does not match payload size", commentLen)
	}
	return fingerprint, string(contents[commentOffset+4 : commentOffset+4+commentLen]), nil
}

// splitAddKeyOptsPayload parses the add-key-opts body in either the versioned
// (v1, carrying the source filepath) or the legacy layout.
func splitAddKeyOptsPayload(contents []byte) (pemData []byte, autoload bool, keyFilepath string, err error) {
	if len(contents) < 5 {
		return nil, false, "", fmt.Errorf("vault: add-key-opts: payload too short (%d bytes)", len(contents))
	}
	// Version detection: the legacy format starts with a 4-byte PEM length, whose
	// first byte is 0x00 for any realistic key; v1 starts with version byte 0x01.
	if contents[0] == 1 && len(contents) >= 10 {
		// [1 version][4 PEM len][PEM][1 autoload][4 filepath len][filepath]
		pemLen := int(binary.BigEndian.Uint32(contents[1:5]))
		if 5+pemLen > len(contents) {
			return nil, false, "", fmt.Errorf("vault: add-key-opts: PEM length %d exceeds payload", pemLen)
		}
		pemData = contents[5 : 5+pemLen]
		autoloadByte := contents[5+pemLen]
		if autoloadByte != 0 && autoloadByte != 1 {
			return nil, false, "", fmt.Errorf("vault: add-key-opts: invalid autoload byte %d", autoloadByte)
		}
		autoload = autoloadByte == 1
		fpOffset := 5 + pemLen + 1
		if fpOffset+4 <= len(contents) {
			fpLen := int(binary.BigEndian.Uint32(contents[fpOffset : fpOffset+4]))
			if fpOffset+4+fpLen <= len(contents) {
				keyFilepath = string(contents[fpOffset+4 : fpOffset+4+fpLen])
			}
		}
		return pemData, autoload, keyFilepath, nil
	}
	// Legacy: [4 PEM len][PEM][1 autoload]
	pemLen := int(binary.BigEndian.Uint32(contents[:4]))
	if pemLen > len(contents)-5 {
		return nil, false, "", fmt.Errorf("vault: add-key-opts: PEM length %d exceeds payload", pemLen)
	}
	autoloadByte := contents[4+pemLen]
	if autoloadByte != 0 && autoloadByte != 1 {
		return nil, false, "", fmt.Errorf("vault: add-key-opts: invalid autoload byte %d", autoloadByte)
	}
	return contents[4 : 4+pemLen], autoloadByte == 1, "", nil
}

// addedKeyFromPEM parses PEM key material into an AddedKey, carrying the
// comment across when the blob has one.
func addedKeyFromPEM(pemData []byte) (sshagent.AddedKey, error) {
	if k, comment, ok, err := hw.Parse(pemData, nil); ok {
		if err != nil {
			return sshagent.AddedKey{}, fmt.Errorf("vault: add-key-opts: %w", err)
		}
		return sshagent.AddedKey{PrivateKey: k, Comment: comment}, nil
	}
	key, err := ssh.ParseRawPrivateKey(pemData)
	if err != nil {
		return sshagent.AddedKey{}, fmt.Errorf("vault: add-key-opts: parse PEM: %w", err)
	}
	comment := ""
	if parsed, perr := openssh.ParsePrivateKeyBlob(pemData); perr == nil && parsed.Comment != "" {
		comment = parsed.Comment
	}
	return sshagent.AddedKey{PrivateKey: key, Comment: comment}, nil
}

// parseAddKeyOptsPayload parses the add-key-opts body and returns the key ready to add.
func parseAddKeyOptsPayload(contents []byte) (addedKey sshagent.AddedKey, autoload bool, keyFilepath string, err error) {
	pemData, autoload, keyFilepath, err := splitAddKeyOptsPayload(contents)
	if err != nil {
		return sshagent.AddedKey{}, false, "", err
	}
	addedKey, err = addedKeyFromPEM(pemData)
	if err != nil {
		return sshagent.AddedKey{}, false, "", err
	}
	return addedKey, autoload, keyFilepath, nil
}
