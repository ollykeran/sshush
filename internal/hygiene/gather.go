package hygiene

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/secfile"
	"github.com/ollykeran/sshush/internal/syncdir"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
)

// Run looks at the keys of the agent env is of, and at the files cfg names.
func Run(env vaultops.Env, cfg config.Config, l Limits) ([]Finding, error) {
	in, err := Gather(env, cfg)
	if err != nil {
		return nil, err
	}
	return Check(in, l, time.Now()), nil
}

// Gather collects what there is to look at. An agent that does not run is no
// error: its vault's file and the key files say much.
func Gather(env vaultops.Env, cfg config.Config) (Input, error) {
	var in Input
	var recorded []string
	list, err := vaultops.List(env)
	switch {
	case err == nil && list.Initialized && (list.AgentReachable || cfg.IsVault()) && servesVault(env, cfg):
		for _, id := range list.Identities {
			k := Key{Fingerprint: id.Fingerprint, Comment: id.Comment, Type: id.KeyType, Meta: id.Meta, Vault: true}
			k.Public, _ = ssh.ParsePublicKey(id.PublicKey)
			in.Keys = append(in.Keys, k)
			recorded = append(recorded, id.Filepath)
		}
	case err != nil && vaultops.CodeOf(err) == vaultops.CodeVaultLocked:
		return in, err
	default:
		if in.Keys, err = loaded(env.SocketPath); err != nil {
			return in, err
		}
	}
	if cfg.OwnsAgentKeys() {
		paths := append([]string(nil), cfg.KeyPaths...)
		for _, p := range utils.DiscoverKeyPaths(cfg.SearchDirs, false, true, false) {
			paths = append(paths, p.Path)
		}
		for _, p := range recorded {
			if p != "" {
				paths = append(paths, utils.LocalPath(p))
			}
		}
		in.Files = files(paths)
	}
	in.Profiles = profiles(cfg)
	if path := cfg.VaultPathForAgent(); path != "" {
		path = vault.ResolveToFile(path)
		if _, err := os.Stat(path); err == nil {
			in.Synced = syncdir.Provider(path)
		}
		in.Conflicts, in.Others = vaultops.Conflicts(path)
	}
	return in, nil
}

// servesVault reports whether the agent serves a vault, or would.
func servesVault(env vaultops.Env, cfg config.Config) bool {
	s, err := agent.Open(env.SocketPath)
	if err != nil {
		return cfg.IsVault()
	}
	defer s.Close()
	b, err := s.Backend()
	if err != nil {
		return cfg.IsVault()
	}
	return b.Mode == "vault"
}

// loaded is the keys of an agent that is no vault's.
func loaded(socketPath string) ([]Key, error) {
	s, err := agent.Open(socketPath)
	if err != nil {
		return nil, nil // none runs
	}
	defer s.Close()
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	meta, err := s.KeyMeta()
	if errors.Is(err, agent.ErrVaultLocked) {
		return nil, err
	}
	var out []Key
	for _, k := range agent.WithoutCertificates(list) {
		fp := agent.KeyFingerprint(k)
		key := Key{Fingerprint: fp, Comment: k.Comment, Type: k.Type(), Meta: MetaOf(meta, fp)}
		key.Public, _ = ssh.ParsePublicKey(k.Blob)
		out = append(out, key)
	}
	return out, nil
}

// MetaOf is the details of the key fp among those an agent gave.
func MetaOf(all map[string]agent.KeyMeta, fp string) agent.KeyMeta {
	if m, ok := all[fp]; ok {
		return m
	}
	return all[""] // what is so of any key
}

func files(paths []string) []File {
	var out []File
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" {
			continue
		}
		p = utils.ExpandHomeDirectory(p)
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		fi, err := os.Stat(p)
		if seen[p] || err != nil || !fi.Mode().IsRegular() {
			continue
		}
		seen[p] = true
		info, err := keys.ReadPublic(p)
		f := File{Path: utils.DisplayPath(p), Modified: fi.ModTime()}
		switch {
		case err == nil:
			f.Public, f.Encrypted, f.Fingerprint = info.PublicKey, info.Encrypted, ssh.FingerprintSHA256(info.PublicKey)
			if info.Comment != filepath.Base(p) { // which stands in for none
				f.Comment = info.Comment
			}
		case errors.Is(err, keys.ErrNoPublicKey):
			f.Encrypted = true
		default:
			continue // not a key
		}
		f.Private, err = secfile.IsPrivate(p)
		f.Unknown = err != nil
		out = append(out, f)
	}
	return out
}

// profiles is what is in each profile's vault. That is not secret, so it needs
// none of them to be unlocked.
func profiles(cfg config.Config) map[string][]string {
	out := map[string][]string{}
	for _, name := range cfg.ProfileNames() {
		path, _ := cfg.ProfileVault(name)
		path = vault.ResolveToFile(path)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		store, err := vault.Open(path)
		if err != nil {
			continue
		}
		for _, id := range store.AllIdentities() {
			out[name] = append(out[name], id.Fingerprint)
		}
	}
	return out
}
