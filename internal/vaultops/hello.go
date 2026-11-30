package vaultops

import (
	"errors"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
)

// Quick unlock: opening the vault with Windows Hello, or a TPM key, or by
// being signed in, in place of its passphrase. See package quickunlock.

// HelloStatus says how quick unlock stands.
type HelloStatus struct {
	// Method is how the vault unlocks, or "" when quick unlock is off.
	Method quickunlock.Method
	// Stale reports that what is kept is of the vault as it was before its
	// passphrase was changed, or of another: it unlocks nothing.
	Stale bool
	// Err is why what is kept cannot be read, if it cannot.
	Err error
}

// On reports whether m unlocks the vault.
func (s HelloStatus) On(m quickunlock.Method) bool { return s.Method == m && !s.Stale && s.Err == nil }

// Asks reports whether unlocking asks the user something other than the
// passphrase.
func (s HelloStatus) Asks() bool { return s.Method.Asks() && s.On(s.Method) }

func (e Env) device() quickunlock.Device {
	if e.Device != nil {
		return e.Device
	}
	return quickunlock.Windows
}

// enrollmentVault is the file of the vault that quick unlock is of: the one
// the agent serves, else the one configured.
func (e Env) enrollmentVault() string {
	if f := e.agentVaultFile(); f != "" {
		return f
	}
	return e.vaultFile()
}

// secretsFile is the file of the vault whose secrets a verb changes: one the
// user named, else as enrollmentVault.
func (e Env) secretsFile() string {
	if e.namedVault() {
		return e.vaultFile()
	}
	return e.enrollmentVault()
}

// vaultID is the ID of the vault in the file at path, or nil when it cannot be
// read from here.
func vaultID(path string) []byte {
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		return nil // and do not have Open make the directory
	}
	store, err := vault.Open(path)
	if err != nil {
		return nil
	}
	return vault.ID(store)
}

// Hello says how quick unlock stands. It asks nobody anything.
func Hello(env Env) HelloStatus {
	e, err := quickunlock.Load(env.HelloFile)
	if errors.Is(err, quickunlock.ErrNone) {
		return HelloStatus{}
	}
	if err != nil {
		return HelloStatus{Err: err}
	}
	id := vaultID(env.enrollmentVault())
	return HelloStatus{Method: e.Method, Stale: id != nil && !e.For(id)}
}

// HelloMethod is the method that asks the user that this device has, best
// first, or why it has none.
func HelloMethod(env Env) (quickunlock.Method, error) {
	m, err := quickunlock.Best(env.device())
	if err != nil {
		return "", helloError(err)
	}
	return m, nil
}

// EnableHello turns quick unlock on, in place of what there was, proving the
// right to with cred: the agent being unlocked is not enough. Unless m is
// [quickunlock.SignIn], the device asks the user.
func EnableHello(env Env, cred vault.Credential, m quickunlock.Method) error {
	if env.HelloFile == "" {
		return &OpError{Code: CodeLocalIO, Msg: "there is no config directory to keep quick unlock in"}
	}
	d := env.device()
	if err := d.Available(m); err != nil {
		return helloError(err)
	}
	c, err := open(env, "hello", needAgent)
	if err != nil {
		return err
	}
	defer c.close()
	wrap := func(key []byte) (vault.WrappedKey, error) {
		k, err := vault.WrapMasterKeyOp(c.session, cred, key)
		if errors.Is(err, agent.ErrOpUnknown) {
			return k, tooOldForHello(env, err)
		}
		return k, secretError(c, err, cred)
	}
	// Once with a key that is thrown away, which says whether the passphrase
	// is right before the user is asked for more, and which vault it is of.
	k, err := wrap(make([]byte, 32))
	if err != nil {
		return err
	}
	old, _ := quickunlock.Load(env.HelloFile)
	e, key, err := quickunlock.Enroll(d, m, k.VaultID)
	if err != nil {
		if old != nil && old.Method == m && old.For(k.VaultID) {
			_ = os.Remove(env.HelloFile) // the key it needs is gone
		}
		return helloError(err)
	}
	defer clear(key)
	if k, err = wrap(key); err == nil {
		e.Wrapped = k.Wrapped
		if err = e.Save(env.HelloFile); err != nil {
			err = &OpError{Code: CodeLocalIO, Msg: "write " + utils.DisplayPath(env.HelloFile) + ": " + err.Error(), Err: err}
		}
	}
	if err != nil {
		e.Forget(d)
		return err
	}
	if old != nil && !(old.Method == m && old.For(e.VaultID)) {
		old.Forget(d)
	}
	return nil
}

// DisableHello turns quick unlock off. It reports whether it was on.
func DisableHello(env Env) (bool, error) {
	e, err := quickunlock.Load(env.HelloFile)
	if errors.Is(err, quickunlock.ErrNone) {
		return false, nil
	}
	if rmErr := os.Remove(env.HelloFile); rmErr != nil {
		return false, &OpError{Code: CodeLocalIO, Msg: "delete " + utils.DisplayPath(env.HelloFile) + ": " + rmErr.Error(), Err: rmErr}
	}
	if err == nil {
		e.Forget(env.device())
	}
	return true, nil
}

// UnlockHello unlocks the vault agent by quick unlock. Unless that is at
// sign-in, the device asks the user.
func UnlockHello(env Env) error {
	e, err := quickunlock.Load(env.HelloFile)
	if err != nil {
		return helloError(err)
	}
	c, err := open(env, "unlock", needAgent)
	if err != nil {
		return err
	}
	defer c.close()
	if !c.backend.VaultLocked {
		return c.describe(agent.ErrNotLocked, "")
	}
	// Before the user is asked, where it can be known.
	if id := vaultID(env.enrollmentVault()); id != nil && !e.For(id) {
		return staleError(nil)
	}
	key, err := e.Key(env.device())
	if err != nil {
		return helloError(err)
	}
	defer clear(key)
	err = vault.UnlockWrappedOp(c.session, key, e.Wrapped)
	switch {
	case errors.Is(err, agent.ErrWrongPassphrase):
		return staleError(err)
	case errors.Is(err, agent.ErrOpUnknown):
		return tooOldForHello(env, err)
	}
	return c.describe(err, "")
}

// dropStaleHello deletes what quick unlock keeps once it unlocks nothing any
// more: what it wraps is the master key of the vault as it was, which still
// opens a backup. before is the ID the vault had. It returns the method that
// is off now, or "".
func dropStaleHello(env Env, before []byte) quickunlock.Method {
	e, err := quickunlock.Load(env.HelloFile)
	if err != nil || !e.For(before) {
		return ""
	}
	if removed, err := DisableHello(env); err != nil || !removed {
		return ""
	}
	return e.Method
}

func staleError(err error) error {
	return &OpError{
		Code: CodeHelloStale,
		Msg:  "quick unlock was set up before the vault's passphrase was changed, or for another vault",
		Hint: "Unlock with the passphrase, then run 'sshush vault hello enable'.",
		Err:  err,
	}
}

func tooOldForHello(env Env, err error) error {
	return env.remedy(&OpError{
		Code: CodeAgentTooOld,
		Msg:  "the running sshushd is older than this sshush and knows no quick unlock",
		Hint: "Restart it with 'sshush reload', then try again.",
		Err:  err,
	})
}

func helloError(err error) error {
	switch {
	case errors.Is(err, quickunlock.ErrNone):
		return &OpError{Code: CodeHelloOff, Msg: err.Error(), Hint: "Turn it on with 'sshush vault hello enable'.", Err: err}
	case errors.Is(err, quickunlock.ErrUnavailable):
		return &OpError{Code: CodeHelloUnavailable, Msg: err.Error(), Err: err}
	}
	return &OpError{Code: CodeHelloFailed, Msg: err.Error(), Err: err}
}
