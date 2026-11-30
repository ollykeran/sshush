package tray

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ollykeran/sshush/internal/editcomment"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/utils"
)

// keyChoice is one kind of key the create dialog offers, as 'sshush create'
// takes it.
type keyChoice struct {
	label   string
	keyType string
	bits    int
	with    keys.Spec // the options of a key in hardware
}

// keyChoices are what the create dialog offers, the recommended one first.
var keyChoices = []keyChoice{
	{label: "ED25519 (recommended)", keyType: "ed25519"},
	{label: "RSA 4096", keyType: "rsa", bits: 4096},
	{label: "RSA 3072", keyType: "rsa", bits: 3072},
	{label: "ECDSA P-256", keyType: "ecdsa", bits: 256},
	{label: "ECDSA P-384", keyType: "ecdsa", bits: 384},
	{label: "Security key: ED25519-SK", keyType: keys.TypeED25519SK},
	{label: "Security key: ED25519-SK, requires PIN", keyType: keys.TypeED25519SK, with: keys.Spec{Verify: true}},
	{label: "Security key: ED25519-SK, resident", keyType: keys.TypeED25519SK, with: keys.Spec{Resident: true}},
	{label: "Security key: ED25519-SK, resident, requires PIN", keyType: keys.TypeED25519SK, with: keys.Spec{Resident: true, Verify: true}},
	{label: "Security key: ECDSA-SK", keyType: keys.TypeECDSASK},
	{label: "Security key: ECDSA-SK, requires PIN", keyType: keys.TypeECDSASK, with: keys.Spec{Verify: true}},
	{label: "TPM: ECDSA P-256", keyType: keys.TypeECDSATPM},
	{label: "TPM: ECDSA P-256, requires PIN", keyType: keys.TypeECDSATPM, with: keys.Spec{Protect: hw.ProtectPIN}},
	{label: "TPM: ECDSA P-256, asks Windows Hello", keyType: keys.TypeECDSATPM, with: keys.Spec{Protect: hw.ProtectHello}},
	{label: "TPM: RSA 2048", keyType: keys.TypeRSATPM},
	{label: "TPM: RSA 2048, requires PIN", keyType: keys.TypeRSATPM, with: keys.Spec{Protect: hw.ProtectPIN}},
}

// createHint is the create dialog's line for a kind of key, before anything is
// wrong.
func createHint(choice int) string {
	if choice >= 0 && choice < len(keyChoices) && keys.IsHardwareType(keyChoices[choice].keyType) {
		return "It cannot be copied or backed up: add a second key to your servers too."
	}
	return ""
}

// errKeyExists reports a key file that would be overwritten.
var errKeyExists = errors.New("a file with that name already exists; choose another name")

// suggestKeyPath is where a new key of keyType goes by default:
// ~/.ssh/id_<type>, or id_<type>_2 and so on when that is taken.
func suggestKeyPath(sshDir, keyType string) string {
	name := keys.FileName(keyType)
	ext := filepath.Ext(name)
	base := filepath.Join(sshDir, strings.TrimSuffix(name, ext))
	path := base + ext
	for n := 2; exists(path) || exists(path+".pub"); n++ {
		path = fmt.Sprintf("%s_%d%s", base, n, ext)
	}
	return path
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// CreateKey makes a new key pair of the kind at choice, as 'sshush create'
// does, and writes it to path and path.pub, refusing to overwrite either.
func CreateKey(choice int, comment, path string) error {
	if choice < 0 || choice >= len(keyChoices) {
		return errors.New("choose a kind of key")
	}
	if err := editcomment.Validate(comment); err != nil {
		return errors.New("the name cannot span lines")
	}
	path = utils.ExpandHomeDirectory(strings.TrimSpace(path))
	if path == "" || strings.HasSuffix(path, string(filepath.Separator)) {
		return errors.New("choose where to save the key")
	}
	if exists(path) || exists(path+".pub") {
		return errKeyExists
	}
	k := keyChoices[choice]
	spec := k.with
	spec.Type, spec.Bits, spec.Comment = k.keyType, k.bits, comment
	_, err := keys.CreatePair(spec, filepath.Dir(path), filepath.Base(path))
	return err
}
