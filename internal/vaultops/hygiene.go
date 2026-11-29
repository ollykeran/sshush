package vaultops

import (
	"cmp"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/syncdir"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	ssh "golang.org/x/crypto/ssh"
)

// Conflicts finds the conflict copies of the vault file at path: those of the
// same vault, which can be merged, and those under another passphrase.
func Conflicts(path string) (same, others []string) {
	copies := syncdir.ConflictCopies(path)
	if len(copies) == 0 {
		return nil, nil
	}
	mine := vaultMetadata(path)
	for _, c := range copies {
		switch meta := vaultMetadata(c); {
		case meta == nil: // not a vault
		case vault.SameVault(mine, meta):
			same = append(same, c)
		default:
			others = append(others, c)
		}
	}
	return same, others
}

func vaultMetadata(path string) *vault.VaultMetadata {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var f vault.VaultFile
	if json.Unmarshal(data, &f) != nil || f.Metadata == nil || len(f.Metadata.Canary) == 0 {
		return nil
	}
	return f.Metadata
}

// Merge merges the vault file at src, another copy of the vault, into env's:
// through the agent when it serves that, else in its file. src is then renamed,
// to the name returned, so that it is not found again.
func Merge(env Env, src string) (moved string, err error) {
	data, _, err := readVaultFile(src)
	if err != nil {
		return "", err
	}
	c, err := open(env, "merge", agentIfRunning|mayUnlock)
	if err != nil {
		return "", err
	}
	defer c.close()
	r, err := c.roster()
	if err != nil {
		return "", err
	}
	if !r.initialized {
		return "", notInitializedError(r.vaultPath)
	}
	if samePath(src, r.vaultPath) {
		return "", &OpError{Code: CodeVaultExists, Msg: utils.DisplayPath(src) + " is the vault itself"}
	}
	if c.ownVault() {
		err = vault.MergeOp(c.session, data)
	} else if err = c.openStore(); err == nil {
		err = c.store.MergeFile(data)
	}
	switch {
	case errors.Is(err, vault.ErrOtherVault):
		return "", &OpError{
			Code: CodeOtherVault,
			Msg:  utils.DisplayPath(src) + " is a vault under another passphrase, which cannot be merged",
			Hint: "It is another vault, or the passphrase was changed on one PC while the other was offline. 'sshush export' from it what is missing.",
			Err:  err,
		}
	case err != nil:
		return "", c.describe(err, "")
	}
	moved = src + ".merged-" + time.Now().Format("20060102-150405")
	if err := os.Rename(src, moved); err != nil {
		return "", &OpError{Code: CodeLocalIO, Msg: "merged, but could not rename " + utils.DisplayPath(src) + ": " + err.Error(), Err: err}
	}
	return moved, nil
}

// RotateOptions say what to replace a key with. The zero value is a key of the
// same type or a better one, to be rid of the old one in 30 days.
type RotateOptions struct {
	Type    string // as [keys.Generate] takes it
	Bits    int
	Comment string
	// RetireOn is the date to be rid of the old one on, as [agent.DateFormat].
	RetireOn string
}

// DefaultRetire is how long a key that was replaced is kept.
const DefaultRetire = 30 * 24 * time.Hour

// RotateResult is the key that was replaced and the one in its place.
type RotateResult struct {
	Old, New vault.IdentityInfo
	RetireOn string
}

// Rotate replaces a key in the vault: it makes a new one, which gets all that
// is set for the old one, and marks that to be removed. Nothing is changed on
// any server.
func Rotate(env Env, selector string, o RotateOptions) (RotateResult, error) {
	c, err := open(env, "rotate", needAgent|mayUnlock)
	if err != nil {
		return RotateResult{}, err
	}
	defer c.close()
	old, err := c.resolveIdentity(selector)
	if err != nil {
		return RotateResult{}, c.describe(err, selector)
	}
	if old.Meta.RetireOn != "" {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: "that key has been replaced already",
			Hint: "Remove it with 'sshush rotate --finish " + old.Fingerprint + "'."}
	}
	typ, bits := o.Type, o.Bits
	if typ == "" && (old.Meta.Hardware != nil || openssh.IsSKType(old.KeyType)) {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: "that key is in hardware, and another like it is not made here",
			Hint: "Make one with 'sshush create', or give --type to replace it with a key that is not in hardware."}
	}
	if typ == "" {
		typ, bits = Replacement(old)
	}
	if typ == "rsa" && bits != 0 && bits < 3072 {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: "an RSA key to replace another with is of 3072 bits or more"}
	}
	retire := o.RetireOn
	if retire == "" {
		retire = time.Now().Add(DefaultRetire).Format(agent.DateFormat)
	}
	if err := (agent.KeyMetaEdit{RetireOn: &retire}).Check(); err != nil {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: err.Error(), Err: err}
	}
	comment := o.Comment
	if comment == "" {
		comment = nextComment(old.Comment, c.contents.identities, time.Now())
	}
	pemData, _, err := keys.Generate(typ, bits, comment)
	if err != nil {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: err.Error(), Err: err}
	}
	defer clear(pemData)
	signer, err := ssh.ParsePrivateKey(pemData)
	if err != nil {
		return RotateResult{}, &OpError{Code: CodeBadRotation, Msg: err.Error(), Err: err}
	}
	if err := vault.RotateKey(c.session, old.Fingerprint, pemData, retire); err != nil {
		if errors.Is(err, agent.ErrOpUnknown) {
			return RotateResult{}, env.remedy(&OpError{Code: CodeAgentTooOld, Msg: "the running sshushd is older than this sshush and cannot replace keys",
				Hint: "Restart it with 'sshush reload', then try again.", Err: err})
		}
		return RotateResult{}, c.describe(err, selector)
	}
	pub := signer.PublicKey()
	return RotateResult{Old: old, RetireOn: retire, New: vault.IdentityInfo{
		Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment, KeyType: pub.Type(), PublicKey: pub.Marshal(), Autoload: old.Autoload,
	}}, nil
}

// Replacement is the type of key to replace id with: the same or a better one.
func Replacement(id vault.IdentityInfo) (typ string, bits int) {
	switch pub, _ := ssh.ParsePublicKey(id.PublicKey); id.KeyType {
	case ssh.KeyAlgoECDSA384:
		return "ecdsa", 384
	case ssh.KeyAlgoECDSA521:
		return "ecdsa", 521
	case ssh.KeyAlgoRSA:
		// One that large was somebody's choice, or the server's.
		if c, ok := pub.(ssh.CryptoPublicKey); ok {
			if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok && k.N.BitLen() >= 3072 {
				return "rsa", 4096
			}
		}
	}
	return "ed25519", 0
}

// dated matches what nextComment added before.
var dated = regexp.MustCompile(`\s*\(\d{4}-\d{2}(-\d+)?\)$`)

// nextComment is old with the month after it, and a number where another key
// is called that.
func nextComment(old string, ids []vault.IdentityInfo, now time.Time) string {
	base := cmp.Or(dated.ReplaceAllString(old, ""), "key") + " ("
	month := now.Format("2006-01")
	for n := 1; ; n++ {
		c := base + month + ")"
		if n > 1 {
			c = fmt.Sprintf("%s%s-%d)", base, month, n)
		}
		if !slices.ContainsFunc(ids, func(id vault.IdentityInfo) bool { return id.Comment == c }) {
			return c
		}
	}
}

// Find is the identity selector names, by fingerprint, comment or key file.
func Find(env Env, selector string) (vault.IdentityInfo, error) {
	c, err := open(env, "find", needAgent|mayUnlock)
	if err != nil {
		return vault.IdentityInfo{}, err
	}
	defer c.close()
	id, err := c.resolveIdentity(selector)
	return id, c.describe(err, selector)
}

// VaultExists reports whether there is a vault at path, which is as config has it.
func VaultExists(path string) bool {
	return path != "" && vaultMetadata(resolveVaultPath(path)) != nil
}
