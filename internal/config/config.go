package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/theme"
	"github.com/ollykeran/sshush/internal/utils"
)

// ThemeSection holds [theme] from the TOML config: either name = "preset" or hex keys.
type ThemeSection struct {
	Name    string `toml:"name"`
	Text    string `toml:"text"`
	Focus   string `toml:"focus"`
	Accent  string `toml:"accent"`
	Error   string `toml:"error"`
	Warning string `toml:"warning"`
	NoColor bool   `toml:"no_color"`
}

// Agent backend types for [agent].type.
const (
	AgentTypeVault    = "vault"    // sshushd uses VaultPath as the agent backend.
	AgentTypeKeys     = "keys"     // sshushd loads keys from KeyPaths into an in-memory keyring.
	AgentTypeExternal = "external" // socket_path points at an agent sshush does not own; sshush never starts, stops, or reloads a daemon for it.
	AgentTypeWindows  = "windows"  // Inside WSL: sshushd relays socket_path to the agent of the sshush on the Windows side.
)

// Config is the runtime view of the TOML file (flat fields for callers).
// On disk the file uses [agent], [vault], [server], and [theme] sections.
type Config struct {
	KeyPaths   []string // From [agent].key_paths; when AgentType is not "vault", keys load from these paths.
	SocketPath string   // From [agent].socket_path.
	AgentType  string   // From [agent].type: "vault", "keys", "external", or "windows".
	Shell      string   // From [agent].shell: syntax of the SSH_AUTH_SOCK line ("posix", "fish", "powershell"); empty means posix.
	VaultPath  string   // From [vault].vault_path; set whenever the file lists a path (also for CLI when AgentType is not "vault").
	// SearchDirs is [agent].search_dirs: extra directories searched for private
	// keys (the TUI's Found Keys and 'sshush find'), on top of ~/.ssh and the
	// current directory. Missing or unreadable directories are skipped.
	SearchDirs []string
	// WindowsSSHush is [agent].windows_sshush: sshush.exe as WSL sees it, for
	// AgentType "windows". Empty means sshush.exe on PATH.
	WindowsSSHush string
	// WindowsTransport is [agent].windows_transport, for AgentType "windows":
	// how connections get to Windows. "auto" when the file leaves it out.
	WindowsTransport string
	// HyperVPort is [agent].hyperv_port: on Windows, the Hyper-V socket port
	// the agent also serves WSL2 on; 0 for none.
	HyperVPort uint32
	// PageantEmulation is [agent].pageant_emulation: on Windows the agent also
	// answers programs that look for PuTTY's Pageant (MobaXterm, WinSCP). True
	// when the file leaves it out.
	PageantEmulation bool
	// CygwinSocket is [agent].cygwin_socket: on Windows, the socket file the
	// agent also serves Cygwin and MSYS2 programs on (Git Bash's ssh), ~
	// expanded. The platform default when the file leaves it out; "" when the
	// file sets it to "", which turns it off.
	CygwinSocket string
	// EncryptedKeys is [agent].encrypted_keys: what the agent does at startup
	// with a passphrase-protected file in key_paths: "prompt" (the default)
	// records it for the front end to unlock, "deferred" lists it and asks on
	// first use, "skip" records it but nothing prompts.
	EncryptedKeys string
	Theme         ThemeSection

	// DefaultLifetime is [agent].default_lifetime: how long a key added without
	// a lifetime is kept; 0 for as long as the agent runs.
	DefaultLifetime time.Duration

	// Rules is [[agent.rules]]: the hosts keys are offered to.
	Rules []KeyRule

	// TrackUse is [agent].track_use: the agent keeps when each key was last
	// used. True when the file leaves it out.
	TrackUse bool

	// Profiles is [profiles], the vaults to have the agent serve, and Profile
	// the one this config is of, "" for [vault]'s. VaultPath is that one's;
	// BaseVaultPath is [vault]'s own.
	Profiles      map[string]Profile
	Profile       string
	BaseVaultPath string
	// OwnAgent reports that this is the config of an agent beside the main
	// one, which a profile named by SSHUSH_PROFILE has.
	OwnAgent bool

	// Approval is [approval]: what is asked before a key is used.
	Approval ApprovalConfig

	// Lock is [lock]: when the agent locks its vault by itself.
	Lock LockConfig

	// Hardware is [[hardware]]: the smartcards whose keys the agent offers.
	Hardware []Hardware

	// Tray is [tray]: what the tray does. The agent has no use for it.
	Tray TrayConfig

	// Path is the file this was loaded from, and Dir its directory, or "".
	Path, Dir string

	// Log is [log]: the agent's record of what it was asked.
	Log LogConfig

	ServerListenPort     int64  // From [server].listen_port.
	ServerAuthorizedKeys string // From [server].authorized_keys.
	ServerHostKey        string // From [server].host_key.
	ServerShell          string // From [server].shell; empty means the server daemon's own $SHELL.
	ServerPasswordAuth   bool   // From [server].password_auth; accept the vault's passphrase as an SSH password.
	ServerLogFile        string // From [server].log_file; empty means the platform default.
	ServerLogLevel       string // From [server].log_level: "info" (empty) or "debug".
}

// IsVault reports whether the agent uses the vault backend.
func (c Config) IsVault() bool { return c.AgentType == AgentTypeVault }

// IsExternal reports whether socket_path points at an agent sshush does not own.
func (c Config) IsExternal() bool { return c.AgentType == AgentTypeExternal }

// RelaysToWindows reports whether the daemon here only relays socket_path to
// the agent of the sshush on the Windows side of this WSL distro.
func (c Config) RelaysToWindows() bool { return c.AgentType == AgentTypeWindows }

// OwnsAgentKeys reports whether this config says what the agent should hold:
// its key_paths, or its vault. It does not for an agent that lives somewhere
// else, and nothing here may then be reconciled against the agent's keys.
func (c Config) OwnsAgentKeys() bool {
	return c.AgentType == AgentTypeKeys || c.AgentType == AgentTypeVault
}

// configDocument matches the on-disk TOML layout.
type configDocument struct {
	Agent  agentSection  `toml:"agent"`
	Vault  vaultSection  `toml:"vault"`
	Server serverSection `toml:"server"`
	Log    *logSection   `toml:"log,omitempty"`
	Theme  ThemeSection  `toml:"theme"`

	Approval *approvalSection `toml:"approval,omitempty"`
	Lock     *lockSection     `toml:"lock,omitempty"`
	Tray     *traySection     `toml:"tray,omitempty"`

	Profiles map[string]profileSection `toml:"profiles,omitempty"`

	Hardware []hardwareSection `toml:"hardware,omitempty"`
}

type agentSection struct {
	SocketPath string   `toml:"socket_path"`
	KeyPaths   []string `toml:"key_paths"`
	Type       string   `toml:"type"`
	Shell      string   `toml:"shell,omitempty"`
	// SearchDirs lists extra directories to look for private keys in.
	SearchDirs []string `toml:"search_dirs,omitempty"`
	// WindowsSSHush is only meaningful for type = "windows".
	WindowsSSHush string `toml:"windows_sshush,omitempty"`
	// WindowsTransport too. Empty means "auto".
	WindowsTransport string `toml:"windows_transport,omitempty"`
	// HyperVPort is a pointer so that leaving it out (the default port) and 0
	// (off) differ.
	HyperVPort *int64 `toml:"hyperv_port,omitempty"`
	// PageantEmulation is a pointer so a file that leaves it out means true.
	PageantEmulation *bool `toml:"pageant_emulation,omitempty"`
	// CygwinSocket is a pointer so that leaving it out (the default path) and
	// "" (off) differ.
	CygwinSocket *string `toml:"cygwin_socket,omitempty"`
	// EncryptedKeys is empty when left out, which means "prompt".
	EncryptedKeys string `toml:"encrypted_keys,omitempty"`
	// DefaultLifetime is a duration; empty or "0" is none.
	DefaultLifetime string `toml:"default_lifetime,omitempty"`
	// Profile is one of [profiles], or empty.
	Profile string `toml:"profile,omitempty"`
	// TrackUse is a pointer so a file that leaves it out means true.
	TrackUse *bool `toml:"track_use,omitempty"`
	// Rules must be last: what follows an array of tables is in it.
	Rules []ruleSection `toml:"rules,omitempty"`
}

// pageantEmulation is [agent].pageant_emulation, true when the file leaves it
// out.
func (a agentSection) pageantEmulation() bool {
	return a.PageantEmulation == nil || *a.PageantEmulation
}

// cygwinSocket is [agent].cygwin_socket as the file says it: the default
// path when it is left out, and nothing off Windows, where there is no such
// thing.
func (a agentSection) cygwinSocket() string {
	switch {
	case goruntime.GOOS != "windows":
		return ""
	case a.CygwinSocket == nil:
		return platform.DefaultCygwinSocketPath()
	default:
		return strings.TrimSpace(*a.CygwinSocket)
	}
}

type vaultSection struct {
	VaultPath string `toml:"vault_path"`
}

type serverSection struct {
	ListenPort     int64  `toml:"listen_port"`
	AuthorizedKeys string `toml:"authorized_keys"`
	HostKey        string `toml:"host_key"`
	Shell          string `toml:"shell"`
	PasswordAuth   bool   `toml:"password_auth"`
	LogFile        string `toml:"log_file"`
	LogLevel       string `toml:"log_level"`
}

// configDocumentThemePreset is used when encoding theme preset-only (avoid empty hex keys in file).
type configDocumentThemePreset struct {
	Agent  agentSection  `toml:"agent"`
	Vault  vaultSection  `toml:"vault"`
	Server serverSection `toml:"server"`
	Log    *logSection   `toml:"log,omitempty"`
	Theme  struct {
		Name string `toml:"name"`
	} `toml:"theme"`

	Approval *approvalSection `toml:"approval,omitempty"`
	Lock     *lockSection     `toml:"lock,omitempty"`
	Tray     *traySection     `toml:"tray,omitempty"`

	Profiles map[string]profileSection `toml:"profiles,omitempty"`

	Hardware []hardwareSection `toml:"hardware,omitempty"`
}

func toDocument(cfg Config) configDocument {
	a := agentSection{
		SocketPath: cfg.SocketPath,
		KeyPaths:   cfg.KeyPaths,
		Type:       cfg.AgentType,
		Shell:      cfg.Shell,
		SearchDirs: cfg.SearchDirs,

		WindowsSSHush: cfg.WindowsSSHush,
		EncryptedKeys: encryptedKeysForFile(cfg.EncryptedKeys),

		DefaultLifetime: lifetimeForFile(cfg.DefaultLifetime),
		Rules:           rulesForFile(cfg.Rules),
		Profile:         cfg.Profile,
	}
	if !cfg.TrackUse {
		// Only false is written: left out, it is true.
		a.TrackUse = &cfg.TrackUse
	}
	if !cfg.PageantEmulation {
		// Only false is written: left out, it is true.
		a.PageantEmulation = &cfg.PageantEmulation
	}
	if goruntime.GOOS == "windows" && cfg.CygwinSocket != platform.DefaultCygwinSocketPath() {
		// Only a path other than the default, or "" for off, is written.
		a.CygwinSocket = &cfg.CygwinSocket
	}
	if cfg.WindowsTransport != TransportAuto {
		a.WindowsTransport = cfg.WindowsTransport
	}
	if goruntime.GOOS == "windows" && cfg.HyperVPort != DefaultHyperVPort {
		port := int64(cfg.HyperVPort)
		a.HyperVPort = &port
	}
	if a.KeyPaths == nil {
		a.KeyPaths = []string{}
	}
	doc := configDocument{Agent: a, Log: logForFile(cfg.Log), Theme: cfg.Theme, Approval: approvalForFile(cfg.Approval), Lock: lockForFile(cfg.Lock), Tray: trayForFile(cfg.Tray),
		Profiles: profilesForFile(cfg.Profiles), Hardware: hardwareForFile(cfg.Hardware)}
	if cfg.Profile != "" {
		// Its vault is not [vault]'s.
		doc.Vault = vaultSection{VaultPath: cfg.BaseVaultPath}
	} else if cfg.VaultPath != "" {
		doc.Vault = vaultSection{VaultPath: cfg.VaultPath}
	}
	if cfg.ServerListenPort != 0 || cfg.ServerAuthorizedKeys != "" || cfg.ServerHostKey != "" || cfg.ServerShell != "" || cfg.ServerPasswordAuth ||
		cfg.ServerLogFile != "" || cfg.ServerLogLevel != "" {
		doc.Server = serverSection{
			ListenPort:     cfg.ServerListenPort,
			AuthorizedKeys: cfg.ServerAuthorizedKeys,
			HostKey:        cfg.ServerHostKey,
			Shell:          cfg.ServerShell,
			PasswordAuth:   cfg.ServerPasswordAuth,
			LogFile:        cfg.ServerLogFile,
			LogLevel:       cfg.ServerLogLevel,
		}
	}
	return doc
}

func (d configDocument) toPresetDocument(name string) configDocumentThemePreset {
	return configDocumentThemePreset{
		Agent:  d.Agent,
		Vault:  d.Vault,
		Server: d.Server,
		Log:    d.Log,
		Theme: struct {
			Name string `toml:"name"`
		}{Name: name},
		Approval: d.Approval,
		Lock:     d.Lock,
		Tray:     d.Tray,
		Profiles: d.Profiles,
		Hardware: d.Hardware,
	}
}

// MarshalConfig serializes cfg to canonical sectioned TOML bytes.
func MarshalConfig(cfg Config) ([]byte, error) {
	doc := toDocument(cfg)
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(doc); err != nil {
		return nil, fmt.Errorf("config: marshal toml: %w", err)
	}
	return buf.Bytes(), nil
}

// EnsureSSHDirectory creates ~/.ssh with mode 0700 if it does not exist.
func EnsureSSHDirectory() {
	if err := os.MkdirAll(utils.ExpandHomeDirectory("~/.ssh"), 0o0700); err != nil {
		return
	}
}

// LoadConfig reads and parses a TOML config file. Paths are expanded (~).
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: read %s: %w", path, err)
	}

	var doc configDocument
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return Config{}, fmt.Errorf("config: parse toml %s: %w", path, err)
	}

	cfg, err := documentToConfig(&doc)
	if err != nil {
		return Config{}, fmt.Errorf("config: validate %s: %w", path, err)
	}

	if abs, err := filepath.Abs(path); err == nil {
		cfg.Path, cfg.Dir = abs, filepath.Dir(abs)
	}
	cfg.SocketPath = utils.ExpandHomeDirectory(cfg.SocketPath)
	if cfg.SocketPath != "" {
		absConfigPath, err := filepath.Abs(path)
		if err != nil {
			absConfigPath = path
		}
		// Relative socket_path (e.g. legacy "sshush.sock" when XDG was unset) must not
		// depend on the process cwd; anchor it to the config file's directory.
		if !filepath.IsAbs(cfg.SocketPath) {
			cfg.SocketPath = filepath.Clean(filepath.Join(filepath.Dir(absConfigPath), cfg.SocketPath))
		}
	}
	cfg.CygwinSocket = utils.ExpandHomeDirectory(cfg.CygwinSocket)
	if cfg.CygwinSocket != "" && !filepath.IsAbs(cfg.CygwinSocket) {
		absConfigPath, err := filepath.Abs(path)
		if err != nil {
			absConfigPath = path
		}
		cfg.CygwinSocket = filepath.Clean(filepath.Join(filepath.Dir(absConfigPath), cfg.CygwinSocket))
	}
	cfg.VaultPath = utils.ExpandHomeDirectory(cfg.VaultPath)
	cfg.WindowsSSHush = utils.ExpandHomeDirectory(cfg.WindowsSSHush)
	cfg.ServerAuthorizedKeys = utils.ExpandHomeDirectory(cfg.ServerAuthorizedKeys)
	cfg.ServerHostKey = utils.ExpandHomeDirectory(cfg.ServerHostKey)
	cfg.ServerShell = utils.ExpandHomeDirectory(cfg.ServerShell)
	cfg.Log.File = utils.ExpandHomeDirectory(cfg.Log.File)
	if cfg.Log.File != "" && !filepath.IsAbs(cfg.Log.File) {
		absConfigPath, err := filepath.Abs(path)
		if err != nil {
			absConfigPath = path
		}
		cfg.Log.File = filepath.Clean(filepath.Join(filepath.Dir(absConfigPath), cfg.Log.File))
	}
	cfg.ServerLogFile = utils.ExpandHomeDirectory(cfg.ServerLogFile)
	for i, p := range cfg.KeyPaths {
		cfg.KeyPaths[i] = utils.ExpandHomeDirectory(p)
	}
	cfg.SearchDirs = expandSearchDirs(cfg.SearchDirs)

	if err := cfg.applyProfile(EnvProfile()); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// expandSearchDirs expands ~ in each [agent].search_dirs entry and drops blank
// ones. Directories are not checked here: one that is missing now may exist by
// the time keys are searched for, and discovery skips any it cannot read.
func expandSearchDirs(dirs []string) []string {
	if len(dirs) == 0 {
		return nil
	}
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d = utils.ExpandHomeDirectory(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// VaultPathForAgent returns the vault file path when the agent should use the vault backend; otherwise empty.
func (c Config) VaultPathForAgent() string {
	if !c.IsVault() || c.VaultPath == "" {
		return ""
	}
	return c.VaultPath
}

// AgentBackendMode returns a short label for the agent storage backend: "vault" or "keys".
// An agent that lives elsewhere ("external", "windows") is reported as "keys": only
// the agent itself can say whether it is a vault, and callers that care ask it.
func (c Config) AgentBackendMode() string {
	if c.IsVault() {
		return AgentTypeVault
	}
	return AgentTypeKeys
}

func documentToConfig(doc *configDocument) (Config, error) {
	switch doc.Agent.Type {
	case AgentTypeVault, AgentTypeKeys, AgentTypeExternal, AgentTypeWindows:
	default:
		return Config{}, style.NewOutput().
			Error("[agent].type is required and must be \"vault\", \"keys\", \"external\", or \"windows\"").
			Info("Configs from before this option existed used [agent].vault = true/false; replace that with type = \"vault\" or type = \"keys\".").
			AsError()
	}

	// socket_path is required for vault/keys (sshush owns and dials a fixed
	// path), but optional for external: a real ssh-agent's socket often
	// changes every launch, so it's resolved from SSH_AUTH_SOCK at runtime instead.
	if doc.Agent.SocketPath == "" && doc.Agent.Type != AgentTypeExternal {
		return Config{}, style.NewOutput().
			Error("[agent].socket_path is required").
			AsError()
	}

	if !platform.ValidShell(doc.Agent.Shell) {
		return Config{}, style.NewOutput().
			Error("[agent].shell must be \"posix\" (or \"sh\", \"bash\", \"zsh\"), \"fish\" or \"powershell\" (or \"pwsh\")").
			AsError()
	}

	encryptedKeys := strings.TrimSpace(doc.Agent.EncryptedKeys)
	switch encryptedKeys {
	case "":
		encryptedKeys = EncryptedKeysPrompt
	case EncryptedKeysPrompt, EncryptedKeysDeferred, EncryptedKeysSkip:
	default:
		return Config{}, style.NewOutput().
			Error("[agent].encrypted_keys must be \"prompt\", \"deferred\" or \"skip\"").
			AsError()
	}

	transport, err := windowsTransport(doc.Agent.WindowsTransport)
	if err != nil {
		return Config{}, err
	}
	hyperVPort, err := doc.Agent.hyperVPort()
	if err != nil {
		return Config{}, err
	}

	vaultPath := doc.Vault.VaultPath
	switch doc.Agent.Type {
	case AgentTypeVault:
		if vaultPath == "" && doc.Profiles[strings.TrimSpace(doc.Agent.Profile)].VaultPath == "" {
			return Config{}, style.NewOutput().
				Error("when [agent].type is \"vault\", [vault].vault_path must be set").
				AsError()
		}
	case AgentTypeKeys:
		hasKeys := doc.Agent.KeyPaths != nil
		hasVaultPath := vaultPath != ""
		if !hasKeys && !hasVaultPath {
			return Config{}, style.NewOutput().
				Error("config must set [agent].key_paths and/or [vault].vault_path when [agent].type is \"keys\"").
				Info("Use key_paths for the agent; optional vault_path for sshush vault commands while the agent uses key_paths.").
				AsError()
		}
	case AgentTypeExternal:
		// No key material requirement: sshush is a pure client of an agent it does not manage.
	case AgentTypeWindows:
		// Nor here: the keys are the Windows agent's, and the daemon only relays to it.
	}

	logCfg, err := logFromFile(doc.Log)
	if err != nil {
		return Config{}, err
	}

	approvalCfg, err := approvalFromFile(doc.Approval)
	if err != nil {
		return Config{}, err
	}
	lockCfg, err := lockFromFile(doc.Lock)
	if err != nil {
		return Config{}, err
	}
	trayCfg, err := trayFromFile(doc.Tray)
	if err != nil {
		return Config{}, err
	}
	lifetime, err := lifetimeFromFile(doc.Agent.DefaultLifetime)
	if err != nil {
		return Config{}, err
	}

	rules, err := rulesFromFile(doc.Agent.Rules)
	if err != nil {
		return Config{}, err
	}

	profiles, err := profilesFromFile(doc.Profiles)
	if err != nil {
		return Config{}, err
	}

	hardware, err := hardwareFromFile(doc.Hardware)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Hardware:             hardware,
		Profiles:             profiles,
		Profile:              strings.TrimSpace(doc.Agent.Profile),
		TrackUse:             doc.Agent.TrackUse == nil || *doc.Agent.TrackUse,
		Rules:                rules,
		Approval:             approvalCfg,
		Lock:                 lockCfg,
		Tray:                 trayCfg,
		DefaultLifetime:      lifetime,
		Log:                  logCfg,
		SocketPath:           doc.Agent.SocketPath,
		KeyPaths:             doc.Agent.KeyPaths,
		AgentType:            doc.Agent.Type,
		Shell:                doc.Agent.Shell,
		SearchDirs:           doc.Agent.SearchDirs,
		VaultPath:            vaultPath,
		WindowsSSHush:        doc.Agent.WindowsSSHush,
		WindowsTransport:     transport,
		HyperVPort:           hyperVPort,
		PageantEmulation:     doc.Agent.pageantEmulation(),
		CygwinSocket:         doc.Agent.cygwinSocket(),
		EncryptedKeys:        encryptedKeys,
		Theme:                doc.Theme,
		ServerListenPort:     doc.Server.ListenPort,
		ServerAuthorizedKeys: doc.Server.AuthorizedKeys,
		ServerHostKey:        doc.Server.HostKey,
		ServerShell:          doc.Server.Shell,
		ServerPasswordAuth:   doc.Server.PasswordAuth,
		ServerLogFile:        doc.Server.LogFile,
		ServerLogLevel:       doc.Server.LogLevel,
	}
	return cfg, nil
}

// ResolveThemeFromConfig returns the effective theme from config. If name is set, use that preset (name takes precedence over hex keys). Otherwise merge custom hex with default; invalid preset or hex falls back to default.
func ResolveThemeFromConfig(cfg Config) theme.Theme {
	return ResolveThemeFromSection(cfg.Theme)
}

// ResolveThemeFromSection returns the effective theme from a [theme] section.
func ResolveThemeFromSection(s ThemeSection) theme.Theme {
	if s.Name != "" {
		if t, ok := theme.ResolveTheme(s.Name); ok {
			return t
		}
		return theme.DefaultTheme()
	}
	custom := theme.Theme{
		Text:    s.Text,
		Focus:   s.Focus,
		Accent:  s.Accent,
		Error:   s.Error,
		Warning: s.Warning,
	}
	return theme.MergeWithDefault(custom, theme.DefaultTheme())
}

// LoadThemeFromPath reads the config file at path and returns the resolved theme. If the file is missing or unreadable, returns the default theme (no error). Used by theme show when config may not exist or may lack key_paths.
func LoadThemeFromPath(path string) theme.Theme {
	data, err := os.ReadFile(path)
	if err != nil {
		return theme.DefaultTheme()
	}
	var doc configDocument
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return theme.DefaultTheme()
	}
	return ResolveThemeFromSection(doc.Theme)
}

func decodeConfigDocument(data []byte) (configDocument, error) {
	var doc configDocument
	_, err := toml.Decode(string(data), &doc)
	return doc, err
}

// Values of [agent].encrypted_keys. They match the agent package's
// Encrypted constants, which this package cannot import.
const (
	EncryptedKeysPrompt   = "prompt"
	EncryptedKeysDeferred = "deferred"
	EncryptedKeysSkip     = "skip"
)

// encryptedKeysForFile is [agent].encrypted_keys as written to a file: left
// out when it is the default.
func encryptedKeysForFile(v string) string {
	if v == EncryptedKeysPrompt {
		return ""
	}
	return v
}
