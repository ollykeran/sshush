// Package ppk reads and writes PuTTY's private key files (.ppk).
//
// It reads format versions 2 and 3, encrypted (aes256-cbc) or not, for RSA,
// ECDSA (nistp256, nistp384, nistp521) and Ed25519 keys, and writes version
// 3. DSA and Ed448 keys are refused with [ErrUnsupportedAlgorithm]: sshush
// does not hold them. Version 1 files, which PuTTY itself stopped writing in
// 2000, are refused too.
//
// The file's MAC is checked before anything decrypted from it is trusted, so
// a tampered file or a wrong passphrase both report [ErrWrongPassphrase] or
// [ErrBadMAC] instead of returning a key built from garbage.
//
// The format is specified in PuTTY's documentation, appendix C ("PPK file
// format").
package ppk

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ollykeran/sshush/internal/kdf/argon2"
	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
)

// Magic is how every PPK file starts, followed by its version number.
const Magic = "PuTTY-User-Key-File-"

var (
	// ErrNotPPK means the data is not a PuTTY private key file.
	ErrNotPPK = errors.New("ppk: not a PuTTY private key file")
	// ErrPassphraseRequired means the file is encrypted and no passphrase was given.
	ErrPassphraseRequired = errors.New("ppk: key is protected by a passphrase")
	// ErrWrongPassphrase means the passphrase given did not decrypt the file:
	// its MAC did not match once decrypted with it.
	ErrWrongPassphrase = errors.New("ppk: incorrect passphrase")
	// ErrBadMAC means an unencrypted file's MAC did not match: it was changed
	// after PuTTYgen wrote it.
	ErrBadMAC = errors.New("ppk: MAC check failed; the file is corrupt or was modified")
	// ErrUnsupportedAlgorithm means the key is of a type sshush does not hold.
	ErrUnsupportedAlgorithm = errors.New("ppk: unsupported key algorithm")
)

// Key is a PPK file's contents once parsed.
type Key struct {
	// Version is the file format version, 2 or 3.
	Version int
	// Algorithm is the SSH key type, such as "ssh-ed25519".
	Algorithm string
	// Encrypted reports whether the file was protected by a passphrase.
	Encrypted bool
	// Comment is the key's comment.
	Comment string
	// PublicKey is the public key, readable without the passphrase.
	PublicKey ssh.PublicKey
	// PrivateKey is the key in the form crypto/ssh takes: *rsa.PrivateKey,
	// *ecdsa.PrivateKey or ed25519.PrivateKey. It is nil when the file is
	// encrypted and was parsed with [ParsePublic].
	PrivateKey any
}

// file is a PPK file's fields, as the file lays them out.
type file struct {
	version    int
	algorithm  string
	encryption string
	comment    string
	public     []byte
	private    []byte // still encrypted when encryption is not "none"
	mac        []byte
	kdf        string // v3: Argon2id, Argon2i or Argon2d
	argonMem   uint32
	argonPass  uint32
	argonPar   uint8
	argonSalt  []byte
}

// leadingJunk is what may come before the magic: a UTF-8 byte-order mark,
// which Notepad adds, and blank space.
var leadingJunk = string(rune(0xFEFF)) + " \t\r\n"

// IsPPK reports whether data looks like a PPK file: it only checks the magic.
func IsPPK(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, leadingJunk), []byte(Magic))
}

// ParsePublic reads the public half of a PPK file, which is never encrypted.
// It does not check the MAC, which needs the passphrase.
func ParsePublic(data []byte) (*Key, error) {
	f, err := parseFile(data)
	if err != nil {
		return nil, err
	}
	pub, err := ssh.ParsePublicKey(f.public)
	if err != nil {
		return nil, fmt.Errorf("ppk: parse public key: %w", err)
	}
	if err := checkAlgorithm(f.algorithm); err != nil {
		return nil, err
	}
	return &Key{
		Version:   f.version,
		Algorithm: f.algorithm,
		Encrypted: f.encryption != "none",
		Comment:   f.comment,
		PublicKey: pub,
	}, nil
}

// Parse reads a PPK file, decrypting it with passphrase when it is encrypted.
// An encrypted file with no passphrase reports [ErrPassphraseRequired], and a
// passphrase that does not decrypt it [ErrWrongPassphrase].
func Parse(data, passphrase []byte) (*Key, error) {
	f, err := parseFile(data)
	if err != nil {
		return nil, err
	}
	if err := checkAlgorithm(f.algorithm); err != nil {
		return nil, err
	}
	encrypted := f.encryption != "none"
	if encrypted && len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	if !encrypted {
		passphrase = nil
	}

	cipherKey, iv, macKey, err := f.deriveKeys(passphrase)
	if err != nil {
		return nil, err
	}
	defer securemem.Free(cipherKey) // the start of Argon2's output, so all of it
	defer clear(macKey)

	private := f.private
	if encrypted {
		if len(private) == 0 || len(private)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("ppk: encrypted private blob is not a whole number of blocks")
		}
		block, err := aes.NewCipher(cipherKey)
		if err != nil {
			return nil, fmt.Errorf("ppk: %w", err)
		}
		private = make([]byte, len(f.private))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(private, f.private)
		securemem.Wipe(block)
		defer clear(private)
	}

	want := f.macOver(macKey, private)
	if subtle.ConstantTimeCompare(want, f.mac) != 1 {
		if encrypted {
			return nil, ErrWrongPassphrase
		}
		return nil, ErrBadMAC
	}

	pub, err := ssh.ParsePublicKey(f.public)
	if err != nil {
		return nil, fmt.Errorf("ppk: parse public key: %w", err)
	}
	priv, err := privateKey(f.algorithm, f.public, private)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ppk: %w", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		return nil, fmt.Errorf("ppk: private key does not match the file's public key")
	}
	return &Key{
		Version:    f.version,
		Algorithm:  f.algorithm,
		Encrypted:  encrypted,
		Comment:    f.comment,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

func checkAlgorithm(alg string) error {
	switch alg {
	case ssh.KeyAlgoRSA, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return nil
	case ssh.KeyAlgoDSA:
		return fmt.Errorf("%w: DSA keys are insecure and not supported; generate a new key", ErrUnsupportedAlgorithm)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// parseFile splits a PPK file into its fields. It accepts LF or CRLF line
// endings and a leading byte-order mark.
func parseFile(data []byte) (*file, error) {
	data = bytes.TrimLeft(data, leadingJunk)
	if !bytes.HasPrefix(data, []byte(Magic)) {
		return nil, ErrNotPPK
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	next := func() (string, string, error) {
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return "", "", fmt.Errorf("ppk: read: %w", err)
			}
			return "", "", fmt.Errorf("ppk: file ends early")
		}
		line := strings.TrimRight(sc.Text(), "\r")
		name, value, ok := strings.Cut(line, ": ")
		if !ok {
			return "", "", fmt.Errorf("ppk: malformed header line %q", line)
		}
		return name, value, nil
	}
	expect := func(want string) (string, error) {
		name, value, err := next()
		if err != nil {
			return "", err
		}
		if name != want {
			return "", fmt.Errorf("ppk: expected %q header, found %q", want, name)
		}
		return value, nil
	}
	lines := func(header string) ([]byte, error) {
		v, err := expect(header)
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			return nil, fmt.Errorf("ppk: bad %s %q", header, v)
		}
		var b strings.Builder
		for i := 0; i < n; i++ {
			if !sc.Scan() {
				return nil, fmt.Errorf("ppk: file ends inside %s", header)
			}
			b.WriteString(strings.TrimSpace(sc.Text()))
		}
		out, err := base64.StdEncoding.DecodeString(b.String())
		if err != nil {
			return nil, fmt.Errorf("ppk: decode %s: %w", header, err)
		}
		return out, nil
	}

	name, alg, err := next()
	if err != nil {
		return nil, err
	}
	f := &file{algorithm: alg}
	switch name {
	case Magic + "2":
		f.version = 2
	case Magic + "3":
		f.version = 3
	case Magic + "1":
		return nil, fmt.Errorf("ppk: version 1 key files are not supported; load it in PuTTYgen and save it again")
	default:
		return nil, fmt.Errorf("ppk: unsupported key file version %q", strings.TrimPrefix(name, Magic))
	}
	if f.encryption, err = expect("Encryption"); err != nil {
		return nil, err
	}
	if f.encryption != "none" && f.encryption != "aes256-cbc" {
		return nil, fmt.Errorf("ppk: unsupported encryption %q", f.encryption)
	}
	if f.comment, err = expect("Comment"); err != nil {
		return nil, err
	}
	if f.public, err = lines("Public-Lines"); err != nil {
		return nil, err
	}
	if f.version == 3 && f.encryption != "none" {
		if f.kdf, err = expect("Key-Derivation"); err != nil {
			return nil, err
		}
		num := func(h string, bits int) (uint64, error) {
			v, err := expect(h)
			if err != nil {
				return 0, err
			}
			n, err := strconv.ParseUint(v, 10, bits)
			if err != nil {
				return 0, fmt.Errorf("ppk: bad %s %q", h, v)
			}
			return n, nil
		}
		mem, err := num("Argon2-Memory", 32)
		if err != nil {
			return nil, err
		}
		passes, err := num("Argon2-Passes", 32)
		if err != nil {
			return nil, err
		}
		par, err := num("Argon2-Parallelism", 8)
		if err != nil {
			return nil, err
		}
		salt, err := expect("Argon2-Salt")
		if err != nil {
			return nil, err
		}
		if f.argonSalt, err = hex.DecodeString(salt); err != nil {
			return nil, fmt.Errorf("ppk: bad Argon2-Salt: %w", err)
		}
		// Bounds keep a hostile file from asking for gigabytes or hours.
		if mem == 0 || mem > 1<<21 || passes == 0 || passes > 1000 || par == 0 {
			return nil, fmt.Errorf("ppk: Argon2 parameters out of range (memory %d KiB, passes %d, parallelism %d)", mem, passes, par)
		}
		f.argonMem, f.argonPass, f.argonPar = uint32(mem), uint32(passes), uint8(par)
	}
	if f.private, err = lines("Private-Lines"); err != nil {
		return nil, err
	}
	mac, err := expect("Private-MAC")
	if err != nil {
		return nil, err
	}
	if f.mac, err = hex.DecodeString(mac); err != nil {
		return nil, fmt.Errorf("ppk: bad Private-MAC: %w", err)
	}
	return f, nil
}

// deriveKeys returns the AES key, IV and MAC key for the file and passphrase
// (nil for an unencrypted file).
func (f *file) deriveKeys(passphrase []byte) (cipherKey, iv, macKey []byte, err error) {
	if f.version == 2 {
		h := sha1.New()
		h.Write([]byte("putty-private-key-file-mac-key"))
		h.Write(passphrase)
		macKey = h.Sum(nil)
		if passphrase == nil {
			return nil, nil, macKey, nil
		}
		var k []byte
		for seq := uint32(0); seq < 2; seq++ {
			h := sha1.New()
			h.Write([]byte{byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq)})
			h.Write(passphrase)
			k = h.Sum(k)
		}
		cipherKey = k[:32]
		return cipherKey, make([]byte, aes.BlockSize), macKey, nil
	}
	if passphrase == nil {
		// An unencrypted v3 file is MACed with an empty key.
		return nil, nil, []byte{}, nil
	}
	const outLen = 32 + 16 + 32
	var out []byte
	switch f.kdf {
	case "Argon2id":
		out = argon2.IDKey(passphrase, f.argonSalt, f.argonPass, f.argonMem, f.argonPar, outLen)
	case "Argon2i":
		out = argon2.Key(passphrase, f.argonSalt, f.argonPass, f.argonMem, f.argonPar, outLen)
	case "Argon2d":
		return nil, nil, nil, fmt.Errorf("ppk: Argon2d key derivation is not supported; save the key again in PuTTYgen with Argon2id")
	default:
		return nil, nil, nil, fmt.Errorf("ppk: unsupported key derivation %q", f.kdf)
	}
	return out[:32], out[32:48], out[48:], nil
}

// macOver computes the file's MAC over its fields and the decrypted
// private blob, padding included.
func (f *file) macOver(macKey, private []byte) []byte {
	h := sha256.New
	if f.version == 2 {
		h = sha1.New
	}
	m := hmac.New(h, macKey)
	m.Write(sshString([]byte(f.algorithm)))
	m.Write(sshString([]byte(f.encryption)))
	m.Write(sshString([]byte(f.comment)))
	m.Write(sshString(f.public))
	m.Write(sshString(private))
	return m.Sum(nil)
}

func sshString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	n := len(b)
	out[0], out[1], out[2], out[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	copy(out[4:], b)
	return out
}

// privateKey builds the private key from the public blob and the decrypted
// private blob. Trailing padding in the private blob is ignored.
func privateKey(alg string, public, private []byte) (any, error) {
	switch alg {
	case ssh.KeyAlgoRSA:
		var pub struct {
			Type string
			E    *big.Int
			N    *big.Int
			Rest []byte `ssh:"rest"`
		}
		var priv struct {
			D    *big.Int
			P    *big.Int
			Q    *big.Int
			Iqmp *big.Int
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(public, &pub); err != nil {
			return nil, fmt.Errorf("ppk: parse RSA public key: %w", err)
		}
		if err := ssh.Unmarshal(private, &priv); err != nil {
			return nil, fmt.Errorf("ppk: parse RSA private key: %w", err)
		}
		if !pub.E.IsInt64() || pub.E.Int64() > 1<<31-1 {
			return nil, fmt.Errorf("ppk: RSA public exponent too large")
		}
		k := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: pub.N, E: int(pub.E.Int64())},
			D:         priv.D,
			Primes:    []*big.Int{priv.P, priv.Q},
		}
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("ppk: RSA key: %w", err)
		}
		k.Precompute()
		return k, nil
	case ssh.KeyAlgoED25519:
		var pub struct {
			Type string
			Key  []byte
		}
		var priv struct {
			Seed []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(public, &pub); err != nil {
			return nil, fmt.Errorf("ppk: parse Ed25519 public key: %w", err)
		}
		if err := ssh.Unmarshal(private, &priv); err != nil {
			return nil, fmt.Errorf("ppk: parse Ed25519 private key: %w", err)
		}
		// PuTTY stores the seed as a little-endian integer with its high
		// zero bytes dropped, so a seed may be shorter than 32 bytes.
		if len(priv.Seed) > ed25519.SeedSize {
			return nil, fmt.Errorf("ppk: Ed25519 private key is %d bytes, want %d", len(priv.Seed), ed25519.SeedSize)
		}
		seed := make([]byte, ed25519.SeedSize)
		defer clear(seed)
		copy(seed, priv.Seed)
		k := ed25519.NewKeyFromSeed(seed)
		if !bytes.Equal(k.Public().(ed25519.PublicKey), pub.Key) {
			return nil, fmt.Errorf("ppk: Ed25519 private key does not match its public key")
		}
		return k, nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		var pub struct {
			Type  string
			Curve string
			Q     []byte
		}
		var priv struct {
			D    *big.Int
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(public, &pub); err != nil {
			return nil, fmt.Errorf("ppk: parse ECDSA public key: %w", err)
		}
		if err := ssh.Unmarshal(private, &priv); err != nil {
			return nil, fmt.Errorf("ppk: parse ECDSA private key: %w", err)
		}
		curve := curveFor(alg)
		x, y := elliptic.Unmarshal(curve, pub.Q) //nolint:staticcheck // the wire form is the uncompressed point
		if x == nil {
			return nil, fmt.Errorf("ppk: bad ECDSA public point")
		}
		return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: priv.D}, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
}

func curveFor(alg string) elliptic.Curve {
	switch alg {
	case ssh.KeyAlgoECDSA384:
		return elliptic.P384()
	case ssh.KeyAlgoECDSA521:
		return elliptic.P521()
	default:
		return elliptic.P256()
	}
}
