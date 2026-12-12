//go:build goexperiment.runtimesecret && linux && (amd64 || arm64)

package securemem

import (
	"runtime/secret"
	"testing"
)

// TestDoIsSecretDo checks a build with runtime/secret uses it, so that it
// cannot be lost without a failure.
func TestDoIsSecretDo(t *testing.T) {
	var in bool
	Do(func() { in = secret.Enabled() })
	if !in || !Status().SecretRuntime {
		t.Fatalf("Do ran outside runtime/secret (Enabled %v, Status %+v)", in, Status())
	}
}
