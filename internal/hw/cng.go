package hw

import (
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/winhello"
	ssh "golang.org/x/crypto/ssh"
)

// Algorithms of TPM keys.
const (
	TPMECDSA = "ECDSA_P256"
	TPMRSA   = "RSA" // of 2048 bits, the most every TPM has
)

// TPM makes and uses keys in the TPM.
type TPM interface {
	Available() error
	// Create makes a key called name, with a PIN that the user chooses if pin
	// is set.
	Create(name, algorithm string, pin bool) (crypto.PublicKey, error)
	// Sign signs a digest: with PKCS #1 v1.5, or for ECDSA to r and s.
	Sign(name string, digest []byte, hash crypto.Hash) ([]byte, error)
	Delete(name string) error
}

// Cards uses the keys of smartcards whose certificates Windows knows.
type Cards interface {
	Available() error
	List() ([]Card, error)
	Sign(thumbprint string, digest []byte, hash crypto.Hash) ([]byte, error)
}

// Card is a smartcard's certificate.
type Card struct {
	Thumbprint string // SHA-1, in upper case hex
	Subject    string
	Public     crypto.PublicKey
}

// CreateTPM makes a key in the TPM.
func CreateTPM(algorithm, protect string) (*Key, error) {
	if err := Available(KindTPM); err != nil {
		return nil, err
	}
	p := current()
	if protect == ProtectHello {
		if err := verifyAvailable(p); err != nil {
			return nil, err
		}
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("sshush-ssh-%x", id)
	pub, err := p.TPM.Create(name, algorithm, protect == ProtectPIN)
	if err != nil {
		return nil, fmt.Errorf("make a key in the TPM: %w", err)
	}
	k := &Key{Kind: KindTPM, Name: name, Protect: protect}
	if k.Public, err = sshPublic(pub); err == nil {
		err = k.check()
	}
	if err != nil {
		_ = p.TPM.Delete(name)
		return nil, err
	}
	return k, nil
}

// verifyAvailable asks nobody anything yet.
func verifyAvailable(p Providers) error {
	if p.Verify == nil {
		return ErrUnavailable
	}
	if providers.Load() != nil {
		return nil // emulated
	}
	return winhello.Available()
}

// Delete deletes a TPM key for good.
func (k *Key) Delete() error {
	if k.Kind != KindTPM || k.check() != nil {
		return errors.New("only a key in the TPM can be deleted")
	}
	if err := Available(KindTPM); err != nil {
		return err
	}
	return current().TPM.Delete(k.Name)
}

// CardKey is a smartcard's key, and what to call it.
type CardKey struct {
	*Key
	Comment string
}

// ListCards is the keys of the smartcards that can be used for SSH.
func ListCards() ([]CardKey, error) {
	if err := Available(KindCard); err != nil {
		return nil, err
	}
	cards, err := current().Cards.List()
	if err != nil {
		return nil, err
	}
	var out []CardKey
	for _, c := range cards {
		pub, err := sshPublic(c.Public)
		if err != nil {
			continue
		}
		k := &Key{Kind: KindCard, Public: pub, Thumbprint: Thumbprint(c.Thumbprint)}
		if _, _, err := k.algorithm(""); err != nil || k.check() != nil {
			continue
		}
		out = append(out, CardKey{k, c.Subject})
	}
	return out, nil
}

// Thumbprint is s as [Card] has it, however it was copied from Windows.
func Thumbprint(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'A' && r <= 'F' {
			return r
		}
		return -1
	}, strings.ToUpper(s))
}

var _ ssh.AlgorithmSigner = signer{}
