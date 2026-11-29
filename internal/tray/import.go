package tray

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keyimport"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/ppk"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/secfile"
	"github.com/ollykeran/sshush/internal/utils"
	ssh "golang.org/x/crypto/ssh"
)

// keyFiles maps the fingerprint of each file in the config's
// [agent].key_paths to the file, read without any passphrase. Files that
// cannot be read are left out.
func keyFiles() map[string]string {
	cfg, err := LoadConfig()
	if err != nil || len(cfg.KeyPaths) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.KeyPaths))
	for _, p := range cfg.KeyPaths {
		if info, err := keys.ReadPublic(p); err == nil {
			out[ssh.FingerprintSHA256(info.PublicKey)] = p
		}
	}
	return out
}

// UnlockKey decrypts the key file at path with a passphrase from ask and
// gives the agent the key, which takes it off the agent's list of keys
// waiting for one.
func UnlockKey(socketPath, path string, ask AskKeyPassphrase) error {
	_, err := AddKeys(socketPath, []string{path}, ask)
	return err
}

// ExportPPK writes the key file at path, decrypted with a passphrase from
// ask if it has one, to out as a PuTTY version 3 .ppk protected by
// newPass. The Save dialog has already asked before out is replaced, but
// the key file itself is never written over.
func ExportPPK(path, out string, ask AskKeyPassphrase, newPass []byte) error {
	if strings.EqualFold(filepath.Clean(path), filepath.Clean(out)) {
		return errors.New("choose another file: that is the key being exported")
	}
	parsed, raw, _, err := keys.LoadWithPassphrase(path, keyPassphrase(ask))
	if err != nil {
		return err
	}
	data, err := ppk.Marshal(raw, parsed.Comment, newPass)
	if err != nil {
		return err
	}
	defer clear(data)
	return secfile.WriteFile(out, data)
}

// errNeedsAdmin reports that the Windows ssh-agent's store can only be read
// from an elevated process.
var errNeedsAdmin = errors.New("only an administrator can read the Windows ssh-agent's store")

// ImportWindowsAgent imports the keys the Windows ssh-agent service holds:
// into the vault when the agent is one, else as OpenSSH key files in
// ~/.ssh protected by newPass, added to [agent].key_paths. It returns what
// it imported and, joined, why the rest were not.
func ImportWindowsAgent(socketPath string, inVault bool, newPass []byte) ([]keyimport.Imported, error) {
	stored, err := wincng.ReadStore(wincng.StorePath)
	if errors.Is(err, wincng.ErrAccessDenied) {
		return nil, errNeedsAdmin
	}
	if err != nil {
		return nil, err
	}
	var s *agent.Session
	if inVault {
		if s, err = agent.Open(socketPath); err != nil {
			return nil, fmt.Errorf("the agent is not running: %w", err)
		}
		defer s.Close()
	}
	var (
		got   []keyimport.Imported
		errs  []error
		files []string
	)
	for _, k := range stored {
		if k.Err != nil {
			errs = append(errs, k.Err)
			continue
		}
		comment := k.Comment
		if comment == "" {
			comment = "windows-agent"
		}
		var imp keyimport.Imported
		if inVault {
			imp, err = keyimport.ToVault(s, k.PrivateKey, comment, "")
		} else {
			imp, err = keyimport.ToFile(utils.ExpandHomeDirectory("~/.ssh"), k.PrivateKey, comment, newPass)
			if err == nil {
				files = append(files, imp.Where)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s", comment, describeAddError(err)))
			continue
		}
		got = append(got, imp)
	}
	if len(files) > 0 {
		if err := addKeyPaths(files); err != nil {
			errs = append(errs, fmt.Errorf("the key files were written, but not added to key_paths: %w", err))
		}
	}
	return got, errors.Join(errs...)
}

// ImportKeyFiles brings .ppk (or other) key files in: into the vault when
// the agent is one, else into [agent].key_paths as they are, and loaded
// now. It returns how many it took and why the others were not.
func ImportKeyFiles(socketPath string, inVault bool, paths []string, ask AskKeyPassphrase) (int, error) {
	if inVault {
		return AddKeys(socketPath, paths, ask)
	}
	if err := addKeyPaths(paths); err != nil {
		return 0, err
	}
	added, err := AddKeys(socketPath, paths, ask)
	if err != nil {
		err = fmt.Errorf("all are in key_paths, but %d not loaded now: %w", len(paths)-added, err)
	}
	return len(paths), err
}

// addKeyPaths adds paths to the config's [agent].key_paths, editing only
// that line.
func addKeyPaths(paths []string) error {
	cfgPath := runtime.ConfigPathDefault()
	s, err := config.ReadCoreSettings(cfgPath)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if !slices.ContainsFunc(s.KeyPaths, func(k string) bool {
			return strings.EqualFold(filepath.Clean(utils.ExpandHomeDirectory(k)), filepath.Clean(p))
		}) {
			s.KeyPaths = append(s.KeyPaths, homePath(p))
		}
	}
	return config.WriteCoreSettingsToPath(cfgPath, s)
}

// pageantFiles is the .ppk files PuTTY and Pageant use that exist, and a
// line for each to show the user.
func pageantFiles() (paths []string, lines []string) {
	for _, f := range wincng.FindPageantKeys() {
		if _, err := os.Stat(f.Path); err != nil {
			continue
		}
		paths = append(paths, f.Path)
		lines = append(lines, utils.DisplayPath(f.Path)+"  ("+f.From+")")
	}
	return paths, lines
}

// droppedKeys is those of the dropped paths that may be private keys: not
// folders, nor the files ssh keeps beside keys.
func droppedKeys(paths []string, isDir func(string) bool) []string {
	var out []string
	for _, p := range paths {
		name := strings.ToLower(p[strings.LastIndexAny(p, `/\`)+1:])
		if strings.HasSuffix(name, ".pub") || name == "known_hosts" || name == "authorized_keys" || name == "config" || isDir(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}
