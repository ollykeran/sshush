package openssh

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/blowfish"
)

// bcryptPBKDF is bcrypt_pbkdf, which derives the key an OpenSSH private key
// file is encrypted with. crypto/ssh has it too, out of reach.
func bcryptPBKDF(passphrase, salt []byte, rounds, keyLen int) ([]byte, error) {
	const block = 32
	if rounds < 1 || len(passphrase) == 0 || len(salt) == 0 || keyLen < 1 || keyLen > 1024 {
		return nil, errors.New("openssh: bad key derivation parameters")
	}
	blocks := (keyLen + block - 1) / block
	key := make([]byte, blocks*block)
	pass := sha512.Sum512(passphrase)
	defer clear(pass[:])
	for b := 1; b <= blocks; b++ {
		salted := sha512.Sum512(binary.BigEndian.AppendUint32(append([]byte(nil), salt...), uint32(b)))
		tmp, err := bcryptHash(pass[:], salted[:])
		if err != nil {
			return nil, err
		}
		out := tmp
		for range rounds - 1 {
			salted = sha512.Sum512(tmp[:])
			if tmp, err = bcryptHash(pass[:], salted[:]); err != nil {
				return nil, err
			}
			for j := range out {
				out[j] ^= tmp[j]
			}
		}
		for i, v := range out {
			key[i*blocks+b-1] = v
		}
	}
	return key[:keyLen], nil
}

func bcryptHash(pass, salt []byte) (out [32]byte, err error) {
	c, err := blowfish.NewSaltedCipher(pass, salt)
	if err != nil {
		return out, err
	}
	for range 64 {
		blowfish.ExpandKey(salt, c)
		blowfish.ExpandKey(pass, c)
	}
	copy(out[:], "OxychromaticBlowfishSwatDynamite")
	for i := 0; i < len(out); i += 8 {
		for range 64 {
			c.Encrypt(out[i:i+8], out[i:i+8])
		}
	}
	for i := 0; i < len(out); i += 4 {
		out[i], out[i+1], out[i+2], out[i+3] = out[i+3], out[i+2], out[i+1], out[i]
	}
	return out, nil
}
