package cli

import (
	"github.com/spf13/cobra"
)

func registerCommands(root *cobra.Command) {
	root.AddCommand(newStartCommand())
	root.AddCommand(newStopCommand())
	root.AddCommand(newReloadCommand())
	root.AddCommand(newListCommand())
	root.AddCommand(newAddCommand())
	root.AddCommand(newRemoveCommand())
	root.AddCommand(newCreateCommand())
	root.AddCommand(newEditCommand())
	root.AddCommand(newExportCommand())
	root.AddCommand(newImportCommand())
	root.AddCommand(newVersionCommand())
	root.AddCommand(newTUICommand())
	root.AddCommand(newThemeCommand())
	root.AddCommand(newFindCommand())
	root.AddCommand(newCompletionCommand())
	root.AddCommand(newLockCommand())
	root.AddCommand(newUnlockCommand())
	root.AddCommand(newUnlockKeyCommand())
	root.AddCommand(newVaultCommand())
	root.AddCommand(newServerCommand())
	root.AddCommand(newLogsCommand())
	root.AddCommand(newApproveCommand())
	root.AddCommand(newGrantsCommand())
	root.AddCommand(newPolicyCommand())
	root.AddCommand(newGenerateCommand())
	root.AddCommand(newValidateCommand())
	root.AddCommand(newSelftestCommand())
	root.AddCommand(newRelayCommand())
	root.AddCommand(newDoctorCommand())
	root.AddCommand(newWSLCommand())
}
