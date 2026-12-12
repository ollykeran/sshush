//go:build !windows

package securesign

import "crypto"

func signPKCS8(keyType string, der, digest []byte, hash crypto.Hash) ([]byte, error) {
	return signGo(keyType, der, digest, hash)
}
