package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
)

// gitConfig is the value of key in git's config, and the scope it is set in.
func (e *env) gitConfig(ctx context.Context, git, key string) (value, scope string) {
	out, err := e.sys.Output(ctx, "", git, "config", "--show-scope", "--get", key)
	if err != nil {
		return "", "" // not set
	}
	scope, value, _ = strings.Cut(strings.TrimSpace(out), "\t")
	return value, scope
}

// system32SSH is the OpenSSH that comes with Windows, or "".
func (e *env) system32SSH() string {
	root := e.sys.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := root + `\System32\OpenSSH\ssh.exe`
	if !e.sys.Exists(p) {
		return ""
	}
	return p
}

// isMSYSSSH reports whether the ssh at path is one built for MSYS2 or Cygwin,
// as Git for Windows' is: those cannot open a named pipe.
func isMSYSSSH(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(p, `\usr\bin\`) || strings.HasPrefix(p, `\usr\bin\`) || strings.Contains(p, "cygwin") || strings.Contains(p, "msys")
}

// firstWord splits a shell command into its program, unquoted, and the rest.
func firstWord(command string) (program, rest string) {
	command = strings.TrimSpace(command)
	if command != "" && (command[0] == '"' || command[0] == '\'') {
		if end := strings.IndexByte(command[1:], command[0]); end >= 0 {
			return command[1 : 1+end], command[end+2:]
		}
	}
	if i := strings.IndexAny(command, " \t"); i >= 0 {
		return command[:i], command[i:]
	}
	return command, ""
}

// parentDir is the directory of a Windows path, on any OS.
func parentDir(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[:i]
	}
	return ""
}

// resolveSSH is the ssh that git at path git runs for program.
func (e *env) resolveSSH(git, program string) string {
	if strings.ContainsAny(program, `\/`) {
		return msysToWindows(program)
	}
	if name := strings.TrimSuffix(strings.ToLower(program), ".exe"); name != "ssh" {
		return program
	}
	// Git for Windows puts its own programs before PATH's, an ssh of its own
	// among them unless it was installed to use another.
	for dir := parentDir(git); dir != ""; dir = parentDir(dir) {
		if p := dir + `\usr\bin\ssh.exe`; e.sys.Exists(p) {
			return p
		}
	}
	if p, err := e.sys.LookPath("ssh"); err == nil {
		return p
	}
	return program
}

func (e *env) gitSSH(ctx context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	git, err := e.sys.LookPath("git")
	if err != nil {
		return skip("git is not on PATH")
	}
	core, scope := e.gitConfig(ctx, git, "core.sshCommand")
	// In the order git has them.
	command, from := "ssh", "git's default"
	fixable := true
	switch {
	case e.sys.Getenv("GIT_SSH_COMMAND") != "":
		command, from, fixable = e.sys.Getenv("GIT_SSH_COMMAND"), "GIT_SSH_COMMAND", false
	case core != "":
		command, from = core, "core.sshCommand ("+scope+")"
		fixable = scope == "global" || scope == "system"
	case e.sys.Getenv("GIT_SSH") != "":
		command, from = `"`+e.sys.Getenv("GIT_SSH")+`"`, "GIT_SSH"
	}
	program, rest := firstWord(command)
	path := e.resolveSSH(git, program)
	base := strings.TrimSuffix(strings.ToLower(path[strings.LastIndexAny(path, `\/`)+1:]), ".exe")
	if strings.Contains(base, "plink") {
		return ok("%s runs %s, which uses Pageant", from, path)
	}
	if !isMSYSSSH(path) {
		return ok("%s runs %s", from, path)
	}

	var r Result
	switch {
	case e.Config.CygwinSocket == "" || !e.Config.OwnsAgentKeys():
		r = fail("%s runs %s, which cannot open sshush's pipe, and the Cygwin socket it could use is off", from, path)
	case e.usesCygwinSocket():
		return ok("%s runs %s, through the Cygwin socket", from, path)
	default:
		r = warn("%s runs %s, which reaches sshush only where SSH_AUTH_SOCK names the Cygwin socket: "+
			"in Git Bash after 'eval $(sshush start --shell bash)', and not in PowerShell or an editor", from, path)
	}
	win := e.system32SSH()
	if !fixable || win == "" {
		return r
	}
	// What follows the program, such as -i, is the user's and stays.
	value := strings.ReplaceAll(win, `\`, "/") + rest
	return r.fixedBy("Set git's global core.sshCommand to "+value, func(ctx context.Context) error {
		if _, err := e.sys.Output(ctx, "", git, "config", "--global", "core.sshCommand", value); err != nil {
			return fmt.Errorf("git config: %w", err)
		}
		return nil
	})
}

// usesCygwinSocket reports whether SSH_AUTH_SOCK, as programs get it, names
// the Cygwin socket.
func (e *env) usesCygwinSocket() bool {
	if e.ProcessEnv && e.sys.Getenv(authSockVar) != "" {
		return e.isCygwinSocket(e.sys.Getenv(authSockVar))
	}
	v, _ := e.sys.UserEnv(authSockVar)
	if v == "" {
		v, _ = e.sys.MachineEnv(authSockVar)
	}
	return e.isCygwinSocket(v)
}

func (e *env) gitSigning(ctx context.Context) Result {
	git, err := e.sys.LookPath("git")
	if err != nil {
		return skip("git is not on PATH")
	}
	if format, _ := e.gitConfig(ctx, git, "gpg.format"); format != "ssh" {
		return skip("git does not sign with SSH keys")
	}
	value, _ := e.gitConfig(ctx, git, "user.signingkey")
	if value == "" {
		return warn("gpg.format is ssh, but user.signingkey is not set")
	}
	pub := e.readSigningKey(value)
	if pub == nil {
		return warn("user.signingkey, %s, is not a public key or the file of one", value)
	}
	a := e.agent()
	if r, unknown := keysUnknown(a); unknown {
		return r
	}
	fp := ssh.FingerprintSHA256(pub)
	if !loaded(a, pub) {
		return warn("the key git signs with, %s, is not loaded; load it with 'sshush add', or choose a loaded one for user.signingkey", fp)
	}
	if r, bad := e.signingProgram(ctx, git); bad {
		return r
	}
	if signers, _ := e.gitConfig(ctx, git, "gpg.ssh.allowedSignersFile"); signers == "" {
		return ok("the key git signs with, %s, is loaded; git cannot verify signatures, as gpg.ssh.allowedSignersFile is not set ('sshush git signing setup' sets it)", fp)
	}
	return ok("the key git signs with, %s, is loaded", fp)
}

// signingProgram finds that git signs with a program that cannot open the pipe.
func (e *env) signingProgram(ctx context.Context, git string) (r Result, bad bool) {
	if !e.windows() || e.usesCygwinSocket() {
		return Result{}, false
	}
	program, _ := e.gitConfig(ctx, git, "gpg.ssh.program")
	path := msysToWindows(program)
	if program == "" || strings.TrimSuffix(strings.ToLower(program), ".exe") == "ssh-keygen" {
		// Git for Windows puts its own programs before PATH's.
		path = ""
		for dir := parentDir(git); dir != "" && path == ""; dir = parentDir(dir) {
			if p := dir + `\usr\bin\ssh-keygen.exe`; e.sys.Exists(p) {
				path = p
			}
		}
	}
	if path == "" || !isMSYSSSH(path) {
		return Result{}, false
	}
	r = warn("git signs with %s, which cannot open sshush's pipe; 'sshush git signing setup' has it use sshush-sign", path)
	win := e.system32SSH()
	if win == "" {
		return r, true
	}
	value := strings.ReplaceAll(parentDir(win), `\`, "/") + "/ssh-keygen.exe"
	return r.fixedBy("Set git's global gpg.ssh.program to "+value, func(ctx context.Context) error {
		if _, err := e.sys.Output(ctx, "", git, "config", "--global", "gpg.ssh.program", value); err != nil {
			return fmt.Errorf("git config: %w", err)
		}
		return nil
	}), true
}

// readSigningKey is the key user.signingkey names: literally, or by its file.
func (e *env) readSigningKey(value string) ssh.PublicKey {
	literal := strings.TrimPrefix(value, "key::")
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(literal)); err == nil {
		return pub
	}
	return e.publicKeyOf(value)
}

// publicKeyOf is the public key in the file at path, or in the .pub beside it.
func (e *env) publicKeyOf(path string) ssh.PublicKey {
	path = e.expand(path)
	for _, p := range []string{path + ".pub", path} {
		data, err := e.sys.ReadFile(p)
		if err != nil {
			continue
		}
		if pub, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
			return pub
		}
	}
	if info, err := keys.ReadPublic(path); err == nil {
		return info.PublicKey
	}
	return nil
}

func (e *env) expand(path string) string {
	if rest, found := strings.CutPrefix(path, "~"); found {
		return e.sys.Home() + rest
	}
	path = strings.ReplaceAll(path, "%d", e.sys.Home())
	if e.windows() {
		return msysToWindows(path)
	}
	return path
}

// sshConfigLine is a setting in an ssh config file.
type sshConfigLine struct {
	n           int
	block       int // which Host or Match it is in
	key, value  string
	asInTheFile string
}

func parseSSHConfig(content string) []sshConfigLine {
	var out []sshConfigLine
	block := 0
	for i, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		end := strings.IndexAny(line, " \t=")
		if end < 0 {
			continue
		}
		key := strings.ToLower(line[:end])
		value := strings.TrimLeft(line[end:], " \t")
		value = strings.Trim(strings.TrimSpace(strings.TrimPrefix(value, "=")), `"`)
		if key == "host" || key == "match" {
			block++
		}
		out = append(out, sshConfigLine{i + 1, block, key, value, line})
	}
	return out
}

func (e *env) sshConfigLines() []sshConfigLine {
	data, err := e.sys.ReadFile(filepath.Join(e.sys.Home(), ".ssh", "config"))
	if err != nil {
		return nil
	}
	return parseSSHConfig(string(data))
}

// configNamesAgent reports whether ~/.ssh/config has an IdentityAgent that
// names the agent.
func (e *env) configNamesAgent() bool {
	for _, l := range e.sshConfigLines() {
		if l.key == "identityagent" && e.isOurs(l.value) {
			return true
		}
	}
	return false
}

func (e *env) sshConfig(context.Context) Result {
	lines := e.sshConfigLines()
	if len(lines) == 0 {
		return ok("no ~/.ssh/config, or nothing in it")
	}
	a := e.agent()
	_, unknown := keysUnknown(a)
	var problems []string
	say := func(l sshConfigLine, what string) {
		problems = append(problems, fmt.Sprintf("line %d, %q: %s", l.n, l.asInTheFile, what))
	}
	for _, l := range lines {
		switch l.key {
		case "identityagent":
			switch v := l.value; {
			case strings.EqualFold(v, "none"):
				say(l, "ssh uses no agent there")
			case v == authSockVar || strings.HasPrefix(v, "$"): // whatever the variable says
			case !e.isOurs(v):
				say(l, "ssh uses another agent there")
			}
		case "identitiesonly":
			if !strings.EqualFold(l.value, "yes") || unknown {
				continue
			}
			files := 0
			for _, f := range lines {
				if f.key != "identityfile" || f.block != l.block {
					continue
				}
				files++
				// Other tokens are not known until ssh connects.
				if strings.Contains(strings.ReplaceAll(f.value, "%d", ""), "%") {
					continue
				}
				if pub := e.publicKeyOf(f.value); pub == nil {
					say(f, "with IdentitiesOnly, and the file has no public key that can be read")
				} else if !loaded(a, pub) {
					say(f, "with IdentitiesOnly, and the agent does not have that key")
				}
			}
			if files == 0 && !hasGlobalIdentityFile(lines) {
				say(l, "with no IdentityFile, ssh offers none of the agent's keys but your default ones")
			}
		}
	}
	if len(problems) > 0 {
		return warn("in ~/.ssh/config: %s", strings.Join(problems, "; "))
	}
	return ok("nothing in ~/.ssh/config gets in the way")
}

// hasGlobalIdentityFile reports whether an IdentityFile applies to every host.
func hasGlobalIdentityFile(lines []sshConfigLine) bool {
	everywhere := map[int]bool{0: true}
	for _, l := range lines {
		if l.key == "host" && l.value == "*" {
			everywhere[l.block] = true
		}
		if l.key == "identityfile" && everywhere[l.block] {
			return true
		}
	}
	return false
}

// vscodeSetting matches the settings that name an ssh or a git, in JSON that
// may have comments: one that starts its line with // is not matched.
var vscodeSetting = regexp.MustCompile(`(?m)^[ \t{]*"(remote\.SSH\.path|git\.path)"\s*:\s*"((?:[^"\\]|\\.)*)"`)

func (e *env) vscode(context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	data, err := e.sys.ReadFile(e.sys.Getenv("APPDATA") + `\Code\User\settings.json`)
	if err != nil {
		return skip("no VS Code settings")
	}
	for _, m := range vscodeSetting.FindAllStringSubmatch(string(data), -1) {
		path := strings.ReplaceAll(m[2], `\\`, `\`)
		// Git for Windows' git is fine: which ssh it runs is git.ssh's business.
		gitForWindows := m[1] == "git.path" && !strings.Contains(strings.ToLower(path), "cygwin") && !strings.Contains(strings.ToLower(path), "msys")
		if !gitForWindows && isMSYSSSH(path) {
			return warn("its setting %q is %s, which cannot open sshush's pipe; use C:\\Windows\\System32\\OpenSSH\\ssh.exe, or remove the setting", m[1], path)
		}
	}
	return ok("its settings name no ssh that cannot reach sshush")
}
