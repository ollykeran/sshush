// Package securesign uses private keys so that they are not left in memory
// after: parsed, used and zeroed inside securemem.Do.
package securesign

import "github.com/ollykeran/sshush/internal/securemem"

// Use calls parse for a private key, then use with it, inside securemem.Do,
// and zeroes the key's private parts (securemem.WipeKey) when use returns.
// use must not keep the key, or anything made from it such as an
// ssh.Signer, past its return; what it returns should be what was signed.
// A key in hardware has no private parts here and is left as it is.
func Use(parse func() (any, error), use func(raw any) error) error {
	var err error
	securemem.Do(func() {
		var raw any
		if raw, err = parse(); err != nil {
			return
		}
		defer securemem.WipeKey(raw)
		err = use(raw)
	})
	return err
}
