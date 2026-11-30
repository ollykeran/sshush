package tray

import (
	"slices"
	"testing"
	"time"
)

// TestHarnessIsQuick has many dialogs opened and closed one after the other:
// see ImmDisableIME in TestMain for what went wrong when it was not.
func TestHarnessIsQuick(t *testing.T) {
	took := make([]time.Duration, 50)
	for i := range took {
		start := time.Now()
		u := onDesktop(t, func() { _, _, _ = promptInput(0, inputSpec{title: "sshush"}) })
		u.dialog().click(idCancel)
		u.wait()
		took[i] = time.Since(start)
	}
	slices.Sort(took)
	t.Logf("median %v, slowest %v", took[len(took)/2], took[len(took)-1])
	if median := took[len(took)/2]; median > 200*time.Millisecond {
		t.Errorf("the median dialog took %v", median)
	}
}
