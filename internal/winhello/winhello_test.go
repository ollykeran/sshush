package winhello

import (
	"errors"
	"testing"
)

// Asking whether it is available shows nothing, and takes the same way
// through the Windows Runtime as asking the user does.
func TestAvailable(t *testing.T) {
	err := Available()
	t.Logf("Windows Hello: %v", err)
	if err != nil && !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
}
