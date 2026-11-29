package tray

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/kdf"
	"golang.org/x/sys/windows/registry"
)

// TestMain keeps every test of this package away from the settings, config
// and sign-in entry of whoever runs it.
func TestMain(m *testing.M) { os.Exit(runTests(m)) }

func runTests(m *testing.M) int {
	// Every vault a test makes pays for its passphrase's derivation.
	kdf.SetInsecureFastParamsForTesting()

	root := fmt.Sprintf(`Software\sshush-test-%d`, os.Getpid())
	settingsKey, runKey = root+`\Tray`, root+`\Run`
	defer deleteTree(root)

	dir, err := os.MkdirTemp("", "sshush-tray-main-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	_ = os.Setenv("SSHUSH_CONFIG", filepath.Join(dir, "config.toml"))
	_ = os.Unsetenv(config.ProfileEnv)
	// Text input waits 2 seconds, after some dialogs for every one, for what
	// serves it on the user's desktop and never will on the tests'. For the
	// whole process: a test's goroutine, on any thread, sends to the dialogs.
	testImmDisableIME.Call(^uintptr(0))
	forbidOS()
	return m.Run()
}

// deleteTree deletes path, in the user's registry, and all that is under it.
func deleteTree(path string) {
	if k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, name := range names {
			deleteTree(path + `\` + name)
		}
	}
	_ = registry.DeleteKey(registry.CURRENT_USER, path)
}
