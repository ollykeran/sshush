package keys

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/hw"
	ssh "golang.org/x/crypto/ssh"
)

// Types of key in hardware, as [Spec] has them.
const (
	TypeED25519SK = "ed25519-sk"
	TypeECDSASK   = "ecdsa-sk"
	TypeECDSATPM  = "ecdsa-tpm"
	TypeRSATPM    = "rsa-tpm"
)

// IsHardwareType reports whether a key of type t is made in hardware.
func IsHardwareType(t string) bool { return IsSKType(t) || IsTPMType(t) }

// IsSKType reports whether a key of type t is made in a security key.
func IsSKType(t string) bool { return t == TypeED25519SK || t == TypeECDSASK }

// IsTPMType reports whether a key of type t is made in the TPM.
func IsTPMType(t string) bool { return t == TypeECDSATPM || t == TypeRSATPM }

// Spec says what key to make.
type Spec struct {
	Type    string // "ed25519", "rsa", "ecdsa" or one of the Type constants
	Bits    int
	Comment string
	// For a key in a security key.
	Resident    bool   // the security key itself remembers it
	Verify      bool   // each use needs the PIN
	Application string // "" for "ssh:"
	// Protect is what each use of a key in the TPM needs: one of package hw's
	// Protect constants, or nothing.
	Protect string
}

// BackupNote is what people are told of a key made in hardware.
const BackupNote = "The key cannot be copied off this device or backed up: if the device is lost, so is the key. " +
	"Add a second key to your servers as well."

// FileName is what a key of type t is called when nobody says.
func FileName(t string) string {
	name := "id_" + strings.ReplaceAll(t, "-", "_")
	if IsTPMType(t) {
		name += ".tpmref"
	}
	return name
}

// Check says what is wrong with s, before anybody is asked for anything.
func (s Spec) Check() error {
	switch {
	case !IsSKType(s.Type) && (s.Resident || s.Verify || s.Application != ""):
		return errors.New("resident, verify-required and application are for keys in a security key (ed25519-sk, ecdsa-sk)")
	case !IsTPMType(s.Type) && s.Protect != "":
		return errors.New("pin and hello are for keys in the TPM (ecdsa-tpm, rsa-tpm)")
	}
	return nil
}

// CreatePair makes the key s says and writes it to dir as [SavePair] does. For
// one in hardware, the private key file says how to use it. It returns the
// public key as an authorized_keys line.
func CreatePair(s Spec, dir, filename string) (pub []byte, err error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if !IsHardwareType(s.Type) {
		priv, pub, err := Generate(s.Type, s.Bits, s.Comment)
		if err != nil {
			return nil, err
		}
		defer clear(priv)
		return pub, SavePair(dir, filename, priv, pub)
	}
	var k *hw.Key
	switch s.Type {
	case TypeED25519SK, TypeECDSASK:
		t := ssh.KeyAlgoSKED25519
		if s.Type == TypeECDSASK {
			t = ssh.KeyAlgoSKECDSA256
		}
		k, err = hw.CreateFIDO(hw.FIDOOptions{Type: t, Application: s.Application, User: s.Comment, Resident: s.Resident, Verify: s.Verify})
	case TypeECDSATPM:
		k, err = hw.CreateTPM(hw.TPMECDSA, s.Protect)
	case TypeRSATPM:
		k, err = hw.CreateTPM(hw.TPMRSA, s.Protect)
	}
	if err != nil {
		return nil, err
	}
	block, err := hw.MarshalPrivateKey(k, s.Comment)
	if err == nil {
		var signer ssh.Signer
		if signer, err = hw.NewSigner(k); err == nil {
			pub = []byte(FormatPublicKey(signer, s.Comment))
			err = SavePair(dir, filename, pem.EncodeToMemory(block), pub)
		}
	}
	if err != nil {
		if k.Kind == hw.KindTPM {
			_ = k.Delete() // nobody would ever find it
		}
		return nil, fmt.Errorf("the key was not kept: %w", err)
	}
	return pub, nil
}
