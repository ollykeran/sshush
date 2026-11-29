package config

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
)

// ProfileEnv is the variable that has a shell use a profile's own agent.
const ProfileEnv = "SSHUSH_PROFILE"

// DefaultProfile is what the vault in [vault] goes by among the profiles.
const DefaultProfile = "default"

// Profile is one of [profiles]: a vault to have the agent serve.
type Profile struct {
	VaultPath string
	// SocketPath is the endpoint of the agent of its own that the profile
	// has in shells where SSHUSH_PROFILE names it; "" for none.
	SocketPath string
}

type profileSection struct {
	VaultPath  string `toml:"vault_path"`
	SocketPath string `toml:"socket_path,omitempty"`
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// CheckProfileName says what is wrong with name as a new profile's, if anything.
func CheckProfileName(name string) error {
	if !profileName.MatchString(name) {
		return fmt.Errorf("%q cannot be a profile's name: one is letters, digits, - and _", name)
	}
	if strings.EqualFold(name, DefaultProfile) {
		return fmt.Errorf("%q is what the vault in [vault] goes by", name)
	}
	return nil
}

// EnvProfile is the profile SSHUSH_PROFILE names, or "".
func EnvProfile() string {
	name := strings.TrimSpace(os.Getenv(ProfileEnv))
	if CheckProfileName(name) != nil {
		return ""
	}
	return name
}

func profilesFromFile(sections map[string]profileSection) (map[string]Profile, error) {
	out := map[string]Profile{}
	for name, s := range sections {
		if err := CheckProfileName(name); err != nil {
			return nil, style.NewOutput().Error("[profiles]: " + err.Error()).AsError()
		}
		if strings.TrimSpace(s.VaultPath) == "" {
			return nil, style.NewOutput().Error("[profiles." + name + "] needs a vault_path").AsError()
		}
		out[name] = Profile(s)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func profilesForFile(profiles map[string]Profile) map[string]profileSection {
	if len(profiles) == 0 {
		return nil
	}
	out := map[string]profileSection{}
	for name, p := range profiles {
		out[name] = profileSection(p)
	}
	return out
}

// ProfileNames is the profiles' names, sorted, after the default where [vault]
// names a vault that is none of theirs.
func (c Config) ProfileNames() []string {
	names := slices.Sorted(maps.Keys(c.Profiles))
	if len(names) == 0 || c.BaseVaultPath == "" {
		return names
	}
	for _, p := range c.Profiles {
		if samePath(p.VaultPath, c.BaseVaultPath) {
			return names
		}
	}
	return append([]string{DefaultProfile}, names...)
}

// ProfileVault is the vault of the profile called name.
func (c Config) ProfileVault(name string) (string, bool) {
	if name == DefaultProfile {
		return c.BaseVaultPath, c.BaseVaultPath != ""
	}
	p, ok := c.Profiles[name]
	return p.VaultPath, ok
}

// ActiveProfile is the profile whose vault this config has the agent serve.
func (c Config) ActiveProfile() string {
	if c.Profile != "" {
		return c.Profile
	}
	for _, name := range slices.Sorted(maps.Keys(c.Profiles)) {
		if samePath(c.Profiles[name].VaultPath, c.VaultPath) {
			return name
		}
	}
	return DefaultProfile
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	return a == b || filepath.Separator == '\\' && strings.EqualFold(a, b)
}

// applyProfile makes c, whose paths are expanded, the config of a profile: the
// one env names, with an agent of its own, else [agent].profile, which the
// agent at [agent].socket_path serves.
func (c *Config) applyProfile(env string) error {
	c.BaseVaultPath = c.VaultPath
	for name, p := range c.Profiles {
		p.VaultPath = utils.ExpandHomeDirectory(p.VaultPath)
		p.SocketPath = utils.ExpandHomeDirectory(p.SocketPath)
		if p.SocketPath != "" && !filepath.IsAbs(p.SocketPath) && c.Dir != "" {
			p.SocketPath = filepath.Join(c.Dir, p.SocketPath)
		}
		c.Profiles[name] = p
	}
	name := c.Profile
	if env != "" {
		name = env
	}
	if name == "" {
		return nil
	}
	p, ok := c.Profiles[name]
	if !ok {
		return style.NewOutput().Error("there is no profile " + name + " in the config").
			Info("'sshush profile list' lists them.").AsError()
	}
	if env != "" && (env != c.Profile || p.SocketPath != "") {
		if err := c.ownAgent(name, p); err != nil {
			return err
		}
	}
	c.Profile = name
	c.VaultPath = p.VaultPath
	return nil
}

// ownAgent makes c the config of a profile's own agent, beside the main one.
// What there can be only one of on the machine is the main one's.
func (c *Config) ownAgent(name string, p Profile) error {
	switch {
	case p.SocketPath == "":
		return style.NewOutput().Error(ProfileEnv + " names " + name + ", which has no agent of its own").
			Info("Give [profiles." + name + "] a socket_path, or unset " + ProfileEnv + " and have the agent serve it with 'sshush profile use " + name + "'.").AsError()
	case !c.OwnsAgentKeys():
		return style.NewOutput().Error("profiles are for an agent that sshush runs here; [agent].type is " + c.AgentType).AsError()
	case samePath(p.SocketPath, c.SocketPath):
		return style.NewOutput().Error("[profiles." + name + "].socket_path is the same as [agent].socket_path").
			Info("Leave it out, or give the profile an endpoint of its own.").AsError()
	}
	c.AgentType, c.SocketPath, c.OwnAgent = AgentTypeVault, p.SocketPath, true
	c.PageantEmulation, c.CygwinSocket, c.HyperVPort = false, "", 0
	// The vault, and not what the main agent loads.
	c.KeyPaths = nil
	if c.Dir != "" && c.Log.File == "" {
		c.Log.File = filepath.Join(c.Dir, "agent-"+name+".log")
	}
	return nil
}

// HelloName is what quick unlock keeps the vault's under: "" for the vault in
// [vault], else its profile.
func (c Config) HelloName() string {
	if c.Profile == "" || c.BaseVaultPath != "" && samePath(c.VaultPath, c.BaseVaultPath) {
		return ""
	}
	return c.Profile
}

// WriteProfile adds a profile to the config file at path.
func WriteProfile(path, name string, p Profile) error {
	if err := CheckProfileName(name); err != nil {
		return err
	}
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		if _, ok := doc.Profiles[name]; ok {
			return "", fmt.Errorf("there is a profile %s already", name)
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += "\n[profiles." + name + "]\nvault_path = " + tomlLiteral(p.VaultPath) + "\n"
		if p.SocketPath != "" {
			text += "socket_path = " + tomlLiteral(p.SocketPath) + "\n"
		}
		return text, nil
	}, func(edited configDocument) error {
		if edited.Profiles[name] != profileSection(p) {
			return fmt.Errorf("edit config: could not add [profiles.%s]; add it to %s by hand", name, utils.DisplayPath(path))
		}
		return nil
	})
}

// WriteActiveProfile has the config file at path make the agent serve the
// profile called name.
func WriteActiveProfile(path, name string) error {
	line := ""
	if name == DefaultProfile {
		name = ""
	} else {
		line = "profile = " + tomlLiteral(name)
	}
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		if _, ok := doc.Profiles[name]; !ok && name != "" {
			return "", fmt.Errorf("there is no profile %s", name)
		}
		return setKey(text, "agent", "profile", line), nil
	}, func(edited configDocument) error {
		if edited.Agent.Profile != name {
			return fmt.Errorf("edit config: could not set [agent].profile in %s; set it there by hand", utils.DisplayPath(path))
		}
		return nil
	})
}
