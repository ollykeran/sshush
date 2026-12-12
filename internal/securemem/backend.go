package securemem

import (
	"runtime"
	"strings"
	"sync"
)

// Where secrets are kept, as [Status] reports it.
const (
	BackendHeap      = "heap"          // the system gave no memory of its own
	BackendLocked    = "locked memory" // off the heap, locked if Status.Unlocked is false
	BackendSecretMem = "memfd_secret"  // Linux: off the kernel's direct map
	SealCryptProtect = "CryptProtectMemory"
	SealKeyring      = "kernel keyring"
	SealNone         = "none"
)

// Info is how this process keeps its secrets, for doctor and info to show.
type Info struct {
	// OS and Arch are the process's, as runtime has them.
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// Memory is the Backend* where the last allocation went.
	Memory string `json:"memory"`
	// Unlocked is whether any allocation could not be locked into memory, and
	// so may be paged out.
	Unlocked bool `json:"unlocked,omitempty"`
	// Sealing is how a [Sealed] keeps its secret between uses (Seal*).
	Sealing string `json:"sealing"`
	// SecretRuntime is whether [Do] has the Go runtime erase what f used.
	SecretRuntime bool `json:"secret_runtime,omitempty"`
}

// String says how secrets are kept, for people.
func (i Info) String() string {
	parts := []string{i.Memory}
	if i.Sealing != SealNone && i.Sealing != "" {
		parts = append(parts, "sealed with "+i.Sealing)
	}
	if i.SecretRuntime {
		parts = append(parts, "runtime/secret")
	}
	return strings.Join(parts, ", ")
}

// Weakness is what keeps secrets less safe than they could be on this
// system, and what to do about it, or "" for nothing.
func (i Info) Weakness() string {
	var w []string
	switch {
	case i.Memory == BackendHeap:
		w = append(w, "secrets are on the Go heap, as the system gave no memory of its own")
	case i.Unlocked:
		w = append(w, "some secrets could not be locked into memory and may be written to swap: raise the agent's locked-memory limit (ulimit -l, or LimitMEMLOCK= for a systemd service)")
	}
	if i.OS == "linux" && i.Sealing == SealNone {
		w = append(w, "the kernel keyring could not be used, so the master key is kept in locked memory, not sealed")
	}
	if i.OS == "linux" && (i.Arch == "amd64" || i.Arch == "arm64") && !i.SecretRuntime {
		w = append(w, "the agent was built without GOEXPERIMENT=runtimesecret, so what Go's crypto copies of RSA and ECDSA keys stays in freed memory until it is reused")
	}
	return strings.Join(w, "; ")
}

var (
	statusMu sync.Mutex
	status   = Info{Memory: BackendHeap, Sealing: SealNone}
)

// Status reports how this process keeps its secrets.
func Status() Info {
	statusMu.Lock()
	defer statusMu.Unlock()
	s := status
	s.OS, s.Arch = runtime.GOOS, runtime.GOARCH
	s.Sealing = sealing()
	s.SecretRuntime = secretRuntime
	return s
}

func noteAlloc(memory string, locked bool) {
	statusMu.Lock()
	defer statusMu.Unlock()
	status.Memory = memory
	if !locked {
		status.Unlocked = true
	}
}
