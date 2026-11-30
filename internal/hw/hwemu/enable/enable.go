//go:build hwemu

// Package enable has the programs that import it use emulated devices, whose
// keys are in the directory SSHUSH_HWEMU_DIR. Without that they use the real
// ones, as they do when built without the hwemu tag.
package enable

import (
	"os"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
)

func init() {
	if dir := os.Getenv("SSHUSH_HWEMU_DIR"); dir != "" {
		hw.Use((&hwemu.Device{Dir: dir}).Providers())
	}
}
