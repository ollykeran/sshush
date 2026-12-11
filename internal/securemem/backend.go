package securemem

import "sync"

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
	// Memory is the Backend* where the last allocation went.
	Memory string
	// Unlocked is whether any allocation could not be locked into memory, and
	// so may be paged out.
	Unlocked bool
	// Sealing is how a [Sealed] keeps its secret between uses (Seal*).
	Sealing string
	// SecretRuntime is whether [Do] has the Go runtime erase what f used.
	SecretRuntime bool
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
