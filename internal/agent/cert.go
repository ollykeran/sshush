package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Why a certificate is not taken.
var (
	ErrCertExpired  = errors.New("agent: the certificate has expired")
	ErrCertMismatch = errors.New("agent: the certificate is for another key")
	ErrCertInvalid  = errors.New("agent: not a valid user certificate")
)

// CertOf is the certificate pub is, or nil when it is a plain key.
func CertOf(pub ssh.PublicKey) *ssh.Certificate {
	switch k := pub.(type) {
	case *ssh.Certificate:
		return k
	case *sshagent.Key:
		// Its Format is left empty by some agents: the blob says what it is.
		if parsed, err := ssh.ParsePublicKey(k.Blob); err == nil {
			cert, _ := parsed.(*ssh.Certificate)
			return cert
		}
	}
	return nil
}

// BaseKey is the key a certificate is for, or pub itself when it is none.
func BaseKey(pub ssh.PublicKey) ssh.PublicKey {
	if cert := CertOf(pub); cert != nil {
		return cert.Key
	}
	return pub
}

// KeyFingerprint is the SHA256 fingerprint of pub, and for a certificate that
// of the key it is for, as ssh-add -l shows it. What is kept for a key (its
// policy, its constraints) goes by this, so it covers the key's certificates.
func KeyFingerprint(pub ssh.PublicKey) string { return ssh.FingerprintSHA256(BaseKey(pub)) }

// WithoutCertificates is keys without the certificates of keys that are in it
// themselves.
func WithoutCertificates(keys []*sshagent.Key) []*sshagent.Key {
	plain := map[string]bool{}
	for _, k := range keys {
		if CertOf(k) == nil {
			plain[ssh.FingerprintSHA256(k)] = true
		}
	}
	out := make([]*sshagent.Key, 0, len(keys))
	for _, k := range keys {
		if CertOf(k) == nil || !plain[KeyFingerprint(k)] {
			out = append(out, k)
		}
	}
	return out
}

// CertExpiry is when cert stops being valid, or the zero time for never.
func CertExpiry(cert *ssh.Certificate) time.Time {
	if cert.ValidBefore > math.MaxInt64 { // ssh.CertTimeInfinity among them
		return time.Time{}
	}
	return time.Unix(int64(cert.ValidBefore), 0)
}

// CertExpired reports whether cert is no longer valid at now.
func CertExpired(cert *ssh.Certificate, now time.Time) bool {
	end := CertExpiry(cert)
	return !end.IsZero() && !now.Before(end)
}

// CheckCertificate returns why cert is not one for pub that can be used: it is
// another key's, its CA did not sign it, or it has expired.
func CheckCertificate(cert *ssh.Certificate, pub ssh.PublicKey) error {
	if cert.Key == nil || cert.SignatureKey == nil || cert.Signature == nil {
		return ErrCertInvalid
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		return ErrCertMismatch
	}
	unsigned := *cert
	unsigned.Signature = nil
	signed := unsigned.Marshal()
	if cert.SignatureKey.Verify(signed[:len(signed)-4], cert.Signature) != nil { // less the empty signature
		return ErrCertInvalid
	}
	if CertExpired(cert, time.Now()) {
		return ErrCertExpired
	}
	return nil
}

// ReadCertificate reads the user certificate in the file at path, as
// ssh-keygen -s writes it.
func ReadCertificate(path string) (*ssh.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, ErrCertInvalid)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, fmt.Errorf("%s: %w", path, ErrCertInvalid)
	}
	return cert, nil
}

// CertificateBeside reads the certificate ssh would use with the key file at
// keyPath, <keyPath>-cert.pub. With no such file it returns nil and no error.
func CertificateBeside(keyPath string, pub ssh.PublicKey) (*ssh.Certificate, error) {
	path := keyPath + "-cert.pub"
	cert, err := ReadCertificate(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := CheckCertificate(cert, pub); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert, nil
}

// CertLines describes cert for people, a line each. What its CA chose has its
// unprintable characters escaped.
func CertLines(cert *ssh.Certificate, now time.Time) []string {
	names := make([]string, len(cert.ValidPrincipals))
	for i, p := range cert.ValidPrincipals {
		names[i] = escape(p)
	}
	principals := strings.Join(names, ", ")
	if principals == "" {
		principals = "(any)"
	}
	return []string{
		"Key ID: " + escape(cert.KeyId),
		"Principals: " + principals,
		"Valid: " + validity(cert, now),
		"CA: " + ssh.FingerprintSHA256(cert.SignatureKey),
	}
}

// escape is s with what cannot be printed escaped.
func escape(s string) string {
	q := fmt.Sprintf("%q", s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}

func validity(cert *ssh.Certificate, now time.Time) string {
	const layout = "2006-01-02 15:04"
	from := "always"
	if cert.ValidAfter > 0 && cert.ValidAfter <= math.MaxInt64 {
		from = time.Unix(int64(cert.ValidAfter), 0).Local().Format(layout)
	}
	end := CertExpiry(cert)
	if end.IsZero() {
		return "from " + from + ", does not expire"
	}
	s := from + " to " + end.Local().Format(layout)
	if CertExpired(cert, now) {
		return s + " (expired)"
	}
	return s + " (expires in " + ShortDuration(end.Sub(now)) + ")"
}

// ShortDuration is d in its largest unit, rounded down: "5d", "3h", "12m".
func ShortDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int64(d/time.Hour))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int64(d/time.Minute))
	}
	return "less than a minute"
}

// CertificateSetter is implemented by agents that attach certificates to keys
// they hold.
type CertificateSetter interface {
	// SetCertificate attaches cert to the key it is for, replacing those the
	// key has from the same CA.
	SetCertificate(cert *ssh.Certificate) error
}

// ExpiryNotifier is implemented by agents that drop certificates once they
// have expired, and say so.
type ExpiryNotifier interface {
	// OnCertExpired has f called for each certificate dropped from now on. It
	// must not call the agent.
	OnCertExpired(f func(fp, comment string, cert *ssh.Certificate))
}

// SetCertificate attaches cert to the key the agent holds for it, replacing
// one from the same CA. An agent without the key reports [ErrIdentityNotFound].
func (s *Session) SetCertificate(cert *ssh.Certificate) error {
	_, err := s.Op(OpSetCertificate, cert.Marshal())
	return err
}

// AddCertificate attaches cert to a key that was just added as key, the plain
// agent protocol's way with an agent that is not sshush's, or is older.
func (s *Session) AddCertificate(key sshagent.AddedKey, cert *ssh.Certificate) error {
	err := s.SetCertificate(cert)
	if errors.Is(err, ErrOpUnsupported) || errors.Is(err, ErrOpUnknown) {
		key.Certificate = cert
		return s.client.Add(key)
	}
	return err
}

// AttachCertificateBeside attaches the certificate beside the key file at path
// (see [CertificateBeside]) to the key, which the agent already holds, and
// reports whether there is one.
func (s *Session) AttachCertificateBeside(path string) (bool, error) {
	info, err := keys.ReadPublic(path)
	if err != nil {
		return false, nil // it has been read once already: nothing to match one to
	}
	cert, err := CertificateBeside(path, info.PublicKey)
	if cert == nil || err != nil {
		return false, err
	}
	return true, s.SetCertificate(cert)
}

// SameIssue reports whether a and b are certificates for one key, from one CA:
// the newer replaces the older.
func SameIssue(a, b *ssh.Certificate) bool {
	return bytes.Equal(a.Key.Marshal(), b.Key.Marshal()) && bytes.Equal(a.SignatureKey.Marshal(), b.SignatureKey.Marshal())
}

// setCertificate does [OpSetCertificate].
func setCertificate(setter CertificateSetter, payload []byte, e *Event) error {
	pub, err := ssh.ParsePublicKey(payload)
	if err != nil {
		return ErrBadRequest
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return ErrBadRequest
	}
	e.KeyFP = KeyFingerprint(cert)
	if err := CheckCertificate(cert, cert.Key); err != nil {
		return fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	return setter.SetCertificate(cert)
}
