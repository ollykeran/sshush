Output demos/vault.gif
Source demos/common.tape

Require sshush

# The fixture's other config: an agent that serves a vault.
Hide
Type "cp ~/.config/sshush/vault-config.toml ~/.config/sshush/config.toml; cd; clear"
Enter
Sleep 500ms
Show

# --no-recovery: the recovery phrase would be in the recording, and copied to
# the clipboard of whoever makes it.
Type "sshush vault init --no-recovery"
Enter
Sleep 800ms
Type "correct-horse-battery"
Enter
Sleep 500ms
Type "correct-horse-battery"
Enter
Sleep 2s

Type "eval $(sshush)"
Enter
Sleep 1s
Type "correct-horse-battery"
Enter
Sleep 2s

Type "clear; sshush vault add ~/.ssh/id_ed25519 ~/.ssh/id_ed25519_work"
Enter
Sleep 1500ms

Type "sshush vault tag work@sshush work production"
Enter
Sleep 1s

Type "sshush list -v"
Enter
Sleep 2s

Type "clear; sshush lock"
Enter
Sleep 1s

Type "sshush list"
Enter
Sleep 1500ms

Type "sshush unlock"
Enter
Sleep 800ms
Type "correct-horse-battery"
Enter
Sleep 2s

Type "sshush list -v"
Enter
Sleep 2s

Type "sshush stop"
Enter
Sleep 1s
