package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshushd"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newReloadCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "reload",
		Short:   "Reload config and reconcile keys with the running agent",
		Example: "sshush reload --config ~/.sshush/config",
		Long: `Reload the config file and reconcile keys with the running agent. 
If the agent is not running, it will be started. This command is affected by config.`,
		Args: argsNoneOrHelp,
		RunE: runReload,
	}
	cmd.Flags().StringP("config", "c", "", "path to config file")
	return cmd
}

type keyInfo struct {
	fingerprint string
	comment     string
	pubKey      ssh.PublicKey
	privKey     interface{}
	path        string // the key file
}

func runReload(cmd *cobra.Command, _ []string) error {
	configPath, err := runtime.ResolveConfigPath(cmd)
	if err != nil {
		return fmt.Errorf("cli: resolve config path: %w", err)
	}
	newCfg, err := LoadMergedConfig(configPath, LoadOverrides{})
	if err != nil {
		return fmt.Errorf("cli: load merged config: %w", err)
	}

	if newCfg.IsExternal() {
		return reloadExternal(newCfg)
	}

	pidFilePath := runtime.PidFilePath()

	if newCfg.RelaysToWindows() {
		// The keys are the Windows agent's, and that agent is reloaded from
		// Windows. All there is to reload here is the relay, which holds
		// nothing: restart it so it picks up this config.
		_ = sshushd.StopDaemon(pidFilePath) // best-effort; may not be running
		style.NewOutput().Info("restarting the relay to the sshush agent on Windows...").Print()
		return runStartDaemon(cmd)
	}

	// Try connecting to the socket from the new config.
	session, err := agent.Open(newCfg.SocketPath)
	needsRestart := err != nil

	// If the new socket didn't work, try SSH_AUTH_SOCK (the old socket).
	if needsRestart {
		if authSock := os.Getenv("SSH_AUTH_SOCK"); authSock != "" && authSock != newCfg.SocketPath {
			session, err = agent.Open(authSock)
		}
	}

	// We have a connection to the live agent: show the diff.
	if err == nil {
		defer session.Close()
		if servesOtherVault(session, newCfg) {
			// Reconciling would take the keys of the one out of the other.
			_ = session.Lock(nil)
			_ = sshushd.StopDaemon(pidFilePath)
			style.NewOutput().Info("restarting sshushd to serve " + utils.DisplayPath(newCfg.VaultPath) + "...").Print()
			return runStartDaemon(cmd)
		}
		needsRestart = needsRestart || newCfg.SocketPath != session.SocketPath()

		if needsRestart {
			buildDiff(session, newCfg, true, configPath).Print()
		} else {
			buildDiff(session, newCfg, false, configPath).Print()
			applyDiff(session, newCfg)
			applyLockPolicy(session, newCfg)
			return nil
		}
	}

	// Socket changed or agent unreachable: stop the old daemon and start a new one.
	if needsRestart {
		_ = sshushd.StopDaemon(pidFilePath) // best-effort; may already be gone
		style.NewOutput().Info("restarting sshushd with new config...").Print()
		return runStartDaemon(cmd)
	}

	return nil
}

// servesOtherVault reports whether the agent behind s serves a vault, and cfg
// names another. A locked one does not say which it serves: where there are
// profiles it may be another's.
func servesOtherVault(s *agent.Session, cfg config.Config) bool {
	b, err := s.Backend()
	if err != nil || b.Mode != "vault" || !cfg.IsVault() || cfg.VaultPath == "" {
		return false
	}
	if b.VaultLocked {
		return len(cfg.Profiles) > 0
	}
	l, err := vault.Identities(s)
	if err != nil || l.VaultPath == "" {
		return false
	}
	want := vault.ResolveToFile(cfg.VaultPath)
	if a, err := os.Stat(l.VaultPath); err == nil {
		if b, err := os.Stat(want); err == nil {
			return !os.SameFile(a, b)
		}
	}
	return filepath.Clean(l.VaultPath) != filepath.Clean(want)
}

// reloadExternal refuses to reload an agent sshush does not own, whether or not
// it answers. Reconciling is the dangerous half: this config's key_paths says
// nothing about what somebody else's agent should hold, so reconciling against
// it would remove every key the agent lists, and when that agent is a
// vault-backed sshushd a removal deletes the identity from its vault.
func reloadExternal(cfg config.Config) error {
	if cfg.SocketPath == "" {
		return style.NewOutput().
			Error("[agent].type = \"external\" but no socket found").
			Info("Set [agent].socket_path, or export SSH_AUTH_SOCK before running sshush, then try again.").
			AsError()
	}
	if !sshushd.CheckAlreadyRunning(cfg.SocketPath) {
		return style.NewOutput().
			Error("cannot reconcile: no agent reachable at " + cfg.SocketPath).
			Info("[agent].type = \"external\": sshush will not stop/start a daemon here; ensure your external agent is running at that socket.").
			AsError()
	}
	return style.NewOutput().
		Error("[agent].type = \"external\": sshush does not manage this agent and will not reload it").
		Info("Its keys are left as they are. Use 'sshush add' and 'sshush remove' to change them.").
		AsError()
}

// desiredKeysFromConfig returns the set of keys that should be in the agent after reload:
// key_paths (from disk) plus vault identities when the agent uses the vault backend. skipWarnings is populated for key_paths parse errors.
func desiredKeysFromConfig(newCfg config.Config) (after []diffEntry, configByFP map[string]keyInfo, skipWarnings []string) {
	configByFP = make(map[string]keyInfo)
	for _, path := range newCfg.KeyPaths {
		pubKey, comment, privKey, err := agent.ParseKeyFromPath(path)
		if errors.Is(err, openssh.ErrEncryptedPrivateKey) {
			// Kept if it is unlocked already, so the reload does not take it
			// out; the agent lists it as pending otherwise.
			if info, perr := keys.ReadPublic(path); perr == nil {
				pubKey, comment, err = info.PublicKey, info.Comment, nil
			}
		}
		if err != nil {
			skipWarnings = append(skipWarnings, fmt.Sprintf("skip %s: %v", utils.DisplayPath(path), err))
			continue
		}
		fp := ssh.FingerprintSHA256(pubKey)
		after = append(after, diffEntry{fp: fp, comment: comment, keyType: pubKey.Type()})
		configByFP[fp] = keyInfo{fingerprint: fp, comment: comment, pubKey: pubKey, privKey: privKey, path: path}
	}
	if vp := newCfg.VaultPathForAgent(); vp != "" {
		resolved := vault.ResolveToFile(vp)
		store, err := vault.Open(resolved)
		if err != nil {
			skipWarnings = append(skipWarnings, fmt.Sprintf("vault %s: %v", utils.DisplayPath(resolved), err))
			return after, configByFP, skipWarnings
		}
		for _, id := range store.AllIdentities() {
			pubKey, err := ssh.ParsePublicKey(id.PublicKey)
			if err != nil {
				continue
			}
			fp := ssh.FingerprintSHA256(pubKey)
			if _, exists := configByFP[fp]; exists {
				continue
			}
			after = append(after, diffEntry{fp: fp, comment: id.Comment, keyType: pubKey.Type()})
			configByFP[fp] = keyInfo{fingerprint: fp, comment: id.Comment, pubKey: pubKey, privKey: nil}
		}
	}
	return after, configByFP, skipWarnings
}

// buildDiff returns an Output containing the key diff, any parse warnings, and an
// optional socket-changed notice. The returned Output is ready to Print().
func buildDiff(session *agent.Session, newCfg config.Config, socketChanged bool, configPath string) *style.Output {
	liveKeys, err := session.List()
	if err != nil {
		return style.NewOutput().Error(fmt.Sprintf("list agent keys: %v", err))
	}
	before := agentKeysToEntries(agent.WithoutCertificates(liveKeys))

	after, _, skipWarnings := desiredKeysFromConfig(newCfg)

	out := style.NewOutput().Add(style.Success(fmt.Sprintf("Reloading keys from config file %s", utils.DisplayPath(configPath))))
	out.Spacer()
	out.Add(printKeysDiff(before, after).String())
	for _, w := range skipWarnings {
		out.Add(w)
	}
	if socketChanged {
		out.Add("[agent].socket_path changed - restart required")
	}
	return out
}

func applyDiff(session *agent.Session, newCfg config.Config) {
	liveKeys, err := session.List()
	if err != nil {
		return
	}
	liveByFP := make(map[string]*sshagent.Key, len(liveKeys))
	for _, k := range liveKeys {
		liveByFP[agent.KeyFingerprint(k)] = k
	}

	_, configByFP, _ := desiredKeysFromConfig(newCfg)

	applyErrs := style.NewOutput()

	// Add keys from key_paths that are in configByFP and have privKey (not in live).
	for fp, info := range configByFP {
		if info.privKey == nil {
			continue
		}
		if _, exists := liveByFP[fp]; !exists {
			if err := session.Add(sshagent.AddedKey{PrivateKey: info.privKey, Comment: info.comment}); err != nil {
				applyErrs.Error(fmt.Sprintf("add %s: %v", info.comment, err))
			}
		}
		// The certificate may be newer than the one the agent has.
		if _, err := session.AttachCertificateBeside(info.path); err != nil && !errors.Is(err, agent.ErrOpUnsupported) && !errors.Is(err, agent.ErrOpUnknown) && !errors.Is(err, agent.ErrVaultLocked) {
			applyErrs.Warn(fmt.Sprintf("certificate of %s: %v", info.comment, err))
		}
	}
	for fp, k := range liveByFP {
		if _, exists := configByFP[fp]; !exists {
			if _, err := session.RemoveByFingerprint(fp); err != nil {
				applyErrs.Error(fmt.Sprintf("remove %s: %v", k.Comment, err))
			}
		}
	}

	if applyErrs.Len() > 0 {
		applyErrs.Print()
	}
	rescanPending(session, newCfg)
}

// rescanPending tells a keys-mode agent the reloaded key_paths, so its list
// of files it could not load is current, and says which need a passphrase.
func rescanPending(session *agent.Session, newCfg config.Config) {
	if newCfg.IsVault() {
		return
	}
	if err := session.RescanPending(newCfg.KeyPaths); err != nil {
		return // an older sshushd, or a locked agent: nothing to report
	}
	printPendingHint(session)
}

// applyLockPolicy has the agent lock by itself as [lock] says from now on. An
// older one that cannot is left as it is, and takes it when it restarts.
func applyLockPolicy(session *agent.Session, cfg config.Config) {
	err := session.SetLockPolicy(sshushd.LockPolicy(cfg.Lock))
	if err != nil && !errors.Is(err, agent.ErrOpUnknown) && !errors.Is(err, agent.ErrOpUnsupported) {
		style.NewOutput().Warn("[lock] was not applied: " + err.Error()).PrintErr()
	}
}
