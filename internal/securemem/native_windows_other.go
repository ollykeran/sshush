//go:build windows && !amd64 && !arm64

package securemem

// Not worked out for this architecture: Native does not wipe.
const contextSize, contextSPOffset = 0, 0
