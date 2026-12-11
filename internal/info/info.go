// Package info gathers what there is to know about sshush here: what runs,
// where everything is, and how it can be reached. The CLI, the TUI and the tray
// show it.
package info

import (
	"encoding/json"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/version"
)

// Where to read on.
const (
	DocsURL   = "https://github.com/ollykeran/sshush/tree/master/docs"
	IssuesURL = "https://github.com/ollykeran/sshush/issues"
)

// Info is what there is to know.
type Info struct {
	Version string `json:"version"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`

	Config string `json:"config"`
	Vault  string `json:"vault,omitempty"`
	Log    string `json:"log,omitempty"`
	Socket string `json:"socket"`
	Cygwin string `json:"cygwin_socket,omitempty"`
	// Pageant is whether the config has the agent answer as Pageant.
	Pageant bool `json:"pageant"`

	// Running reports that an agent answers; what follows is of that one.
	Running bool   `json:"running"`
	Mode    string `json:"mode,omitempty"`
	Locked  bool   `json:"locked,omitempty"`
	// Foreign reports that it is another program's.
	Foreign bool `json:"foreign,omitempty"`
	Keys    int  `json:"keys"`
	// Agent is what the agent says of itself; nil for one that says nothing:
	// another program's, or an older one.
	Agent *agent.Info `json:"agent,omitempty"`
}

// Gather finds out about the sshush configured by cfg, whose agent listens at
// socketPath.
func Gather(cfg config.Config, configPath, socketPath string) Info {
	i := Info{Version: version.Version, Go: goruntime.Version(), OS: goruntime.GOOS, Arch: goruntime.GOARCH,
		Config: configPath, Socket: socketPath, Cygwin: cfg.CygwinSocket,
		Pageant: goruntime.GOOS == "windows" && cfg.OwnsAgentKeys() && cfg.PageantEmulation}
	if cfg.VaultPath != "" {
		i.Vault = vault.ResolveToFile(cfg.VaultPath)
	}
	if cfg.OwnsAgentKeys() && cfg.Log.Level != audit.LevelOff {
		i.Log = platform.AgentLogPath(cfg.Log.File)
	}
	s, err := agent.Open(socketPath)
	if err != nil {
		return i
	}
	defer s.Close()
	b, err := s.Backend()
	if err != nil {
		return i
	}
	i.Running, i.Mode, i.Locked, i.Foreign = true, b.Mode, b.VaultLocked, !b.SpeaksOps
	if keys, err := s.List(); err == nil {
		i.Keys = len(agent.WithoutCertificates(keys))
	}
	if a, err := s.Info(); err == nil {
		i.Agent = &a
	}
	return i
}

// Row is one thing to show.
type Row struct{ Label, Value string }

var endpointNames = map[string]string{
	agent.ViaPipe: "Named pipe", agent.ViaUnix: "Unix socket", agent.ViaPageant: "Pageant",
	agent.ViaCygwin: "Cygwin socket", agent.ViaWSL: "WSL",
}

// Rows is i for people, at now. What a client chose of it has its control
// characters escaped.
func (i Info) Rows(now time.Time) []Row {
	rows := []Row{{"Version", i.Version}, {"Build", i.Go + " " + i.OS + "/" + i.Arch}}
	add := func(label, value string) { rows = append(rows, Row{label, value}) }
	add("Agent", i.state())
	if a := i.Agent; a != nil {
		if a.Version != i.Version {
			add("Agent version", audit.Clean(a.Version)+", restart the agent to update it")
		}
		add("Up for", agent.ShortDuration(max(now.Sub(a.Started), 0)))
	}
	if i.Running && !i.Locked {
		add("Keys", strconv.Itoa(i.Keys)+" loaded")
	}
	if a := i.Agent; a != nil {
		add("Signatures today", strconv.Itoa(a.Signed))
		if m := a.Memory; m != nil {
			add("Memory protection", audit.Clean(m.String()))
		}
		for _, e := range a.Endpoints {
			value := endpointNames[e.Via]
			if value == "" {
				value = e.Via
			}
			if e.Address != "" {
				value += " " + shown(e.Address)
			}
			add("Serves", audit.Clean(value))
		}
		var names []string
		for n := range a.Distros {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			add("WSL distro", audit.Clean(n)+", last "+agent.ShortDuration(max(now.Sub(a.Distros[n]), 0))+" ago")
		}
	}
	add("Config", shown(i.Config))
	if i.Vault != "" {
		add("Vault", shown(i.Vault))
	}
	if i.Log != "" {
		add("Log", shown(i.Log))
	}
	add("Agent socket", shown(i.Socket))
	if i.Cygwin != "" {
		add("Cygwin socket", shown(i.Cygwin))
	}
	if i.OS == "windows" {
		on := "off"
		if i.Pageant {
			on = "on"
		}
		add("Pageant", on)
	}
	add("Documentation", DocsURL)
	add("Problems", IssuesURL)
	return rows
}

func (i Info) state() string {
	switch {
	case !i.Running:
		return "not running"
	case i.Foreign:
		return "another program's"
	case i.Mode == "vault" && i.Locked:
		return "vault, locked"
	case i.Mode == "vault":
		return "vault, unlocked"
	}
	return "key files"
}

// shown is a path as people are shown it. A pipe is no file.
func shown(path string) string {
	if path == "" || strings.HasPrefix(path, `\\.\pipe\`) || strings.Contains(path, ", ") || !strings.ContainsAny(path, `/\`) {
		return path
	}
	return utils.DisplayPath(path)
}

// Text is the rows in two columns.
func Text(rows []Row, newline string) string {
	w := 0
	for _, r := range rows {
		w = max(w, len(r.Label))
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Label + strings.Repeat(" ", w-len(r.Label)+2) + r.Value + newline)
	}
	return strings.TrimSuffix(b.String(), newline)
}

// Diagnostics is i and what doctor found as JSON, fit for a bug report: paths
// in the home directory are shortened, as they have the user's name in them.
func Diagnostics(i Info, r doctor.Report, home string) (string, error) {
	data, err := json.Marshal(struct {
		Info   Info `json:"info"`
		Doctor any  `json:"doctor"`
	}{i, r.JSON()})
	if err != nil {
		return "", err
	}
	// Shortened as text: in what was encoded, a \ is two.
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(shorten(v, homeForms(home)), "", "  ")
	return string(out), err
}

func shorten(v any, homes []string) any {
	switch v := v.(type) {
	case string:
		for _, h := range homes {
			v = replaceHome(v, h)
		}
		return v
	case []any:
		for i := range v {
			v[i] = shorten(v[i], homes)
		}
	case map[string]any:
		for k := range v {
			v[k] = shorten(v[k], homes)
		}
	}
	return v
}

// homeForms is home as it is written by different programs: with \ or /, and
// by Git Bash and WSL for a drive.
func homeForms(home string) []string {
	if home == "" || home == "/" {
		return nil
	}
	home = strings.TrimRight(home, `/\`)
	slashed := strings.ReplaceAll(home, `\`, "/")
	forms := []string{home, strings.ReplaceAll(home, `\`, `\\`), slashed}
	if len(slashed) > 2 && slashed[1] == ':' {
		drive, rest := strings.ToLower(slashed[:1]), slashed[2:]
		forms = append(forms, "/mnt/"+drive+rest, "/"+drive+rest)
	}
	return forms
}

// replaceHome is s with ~ for home, whatever its case, where a path ends or
// goes on after it.
func replaceHome(s, home string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		end := i + len(home)
		if end <= len(s) && strings.EqualFold(s[i:end], home) && (end == len(s) || !nameByte(s[end])) {
			b.WriteByte('~')
			i = end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// nameByte reports whether c goes on with a file's name.
func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c >= 0x80
}
