package vault

import (
	"fmt"
	"time"

	"github.com/ollykeran/sshush/internal/kdf"
)

// EnableRecovery stores the wrapped master key in the store so UnlockWithRecovery
// can restore access. The vault must already be initialized. masterKey is the
// current unlocked master key (not copied; caller keeps ownership).
func EnableRecovery(store *VaultStore, masterKey, mnemonic []byte) error {
	recoverySalt, err := kdf.GenerateSalt()
	if err != nil {
		return fmt.Errorf("vault: generate recovery salt: %w", err)
	}
	recoveryKey := kdf.DeriveKey(mnemonic, recoverySalt)
	defer wipe(recoveryKey)
	wrapped, err := encryptBlob(recoveryKey, masterKey)
	if err != nil {
		return fmt.Errorf("vault: encrypt master key with recovery key: %w", err)
	}
	meta := store.GetMetadata()
	if meta == nil {
		return errWrongPassphrase
	}
	meta.RecoverySalt = recoverySalt
	meta.WrappedMasterKey = wrapped
	meta.RecoveryAt = after(time.Now().UTC(), meta.RecoveryAt)
	store.SetMetadata(meta)
	return store.Save()
}

// EnableRecoveryWithPassphrase reads salt from the store, derives the master key
// from passphrase, then enables recovery with the given mnemonic. Use right after
// Init when creating a vault without --no-recovery.
func EnableRecoveryWithPassphrase(store *VaultStore, passphrase, mnemonic []byte) error {
	meta := store.GetMetadata()
	if meta == nil || len(meta.Salt) == 0 {
		return errWrongPassphrase
	}
	masterKey := kdf.DeriveKey(passphrase, meta.Salt)
	defer wipe(masterKey)
	return EnableRecovery(store, masterKey, mnemonic)
}
