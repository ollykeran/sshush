// Package mobaxterm reads the SSH sessions MobaXterm keeps in MobaXterm.ini,
// and says how OpenSSH would open each.
//
// The format is not documented. What is read here follows what MobaXterm
// writes: a section [Bookmarks] or [Bookmarks_N] for each folder, with
// SubRep= naming it, and a line for each session:
//
//	name=#icon#type%host%port%user%…#terminal settings#start#comment#colour
//
// The icon is only a picture. The type, the first field, is 0 for SSH.
package mobaxterm

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
)

// The fields of an SSH session, counted from its type.
const (
	fType        = 0
	fHost        = 1
	fPort        = 2
	fUser        = 3
	fX11         = 5
	fCompression = 6
	fCommand     = 7
	fGateHosts   = 8
	fGatePorts   = 9
	fGateUsers   = 10
	fKey         = 14
	fGateKeys    = 15
	fProxyType   = 19
	fProxyHost   = 20
	fProxyPort   = 21
	fProxyUser   = 22
	fProxyCmd    = 26
	fAgentFwd    = 34

	typeSSH = "0"
	on      = "-1" // how MobaXterm writes true
)

// The proxies a session can go through, as fProxyType has them.
const (
	ProxyNone = iota
	ProxySOCKS4
	ProxySOCKS5
	ProxyHTTP
	ProxyTelnet
	ProxyLocal
	ProxySSHForward
	ProxySSHCommand
)

// Hop is a gateway, or jump host, on the way to the host.
type Hop struct{ Host, Port, User string }

// Session is an SSH session MobaXterm has saved.
type Session struct {
	Name   string
	Folder string // "" at the top, else as SubRep= has it: "A" or "A\B"

	Host, Port, User string // Port "" or "22" is ssh's default; User "" is none
	X11, Compression bool
	AgentForwarding  bool
	Command          string // run on the host, "" for a shell
	Key              string // private key file, "" for none
	Gateways         []Hop
	GatewayKeys      bool // a gateway has a key of its own

	ProxyType                       int
	ProxyHost, ProxyPort, ProxyUser string
	ProxyCommand                    string
}

// Label is the session as MobaXterm's tree shows it: its folder, then its name.
func (s Session) Label() string {
	if s.Folder == "" {
		return s.Name
	}
	return s.Folder + `\` + s.Name
}

// Env is what MobaXterm's placeholders in paths stand for.
type Env struct {
	CurrentDrive string // such as "C"
	ProfileDir   string // the user's profile folder
}

// EnvNow is Env of this machine.
func EnvNow() Env {
	e := Env{ProfileDir: os.Getenv("USERPROFILE")}
	if v := filepath.VolumeName(os.Getenv("SystemDrive") + `\`); len(v) == 2 && v[1] == ':' {
		e.CurrentDrive = v[:1]
	}
	if e.CurrentDrive == "" {
		e.CurrentDrive = "C"
	}
	return e
}

// Paths is where MobaXterm.ini may be: in the profile of an installed
// MobaXterm, then beside exe, the MobaXterm.exe found, for a portable one.
func Paths(appData, exe string) []string {
	var out []string
	if appData != "" {
		out = append(out, filepath.Join(appData, "MobaXterm", "MobaXterm.ini"))
	}
	if exe != "" {
		out = append(out, filepath.Join(filepath.Dir(exe), "MobaXterm.ini"))
	}
	return out
}

// maxSessions bounds what is read from one file.
const maxSessions = 2000

// Parse reads the SSH sessions of a MobaXterm.ini. Anything else in it,
// including other kinds of session, is left out.
func Parse(data []byte, env Env) []Session {
	text := decode(data)
	var out []Session
	inBookmarks, folder := false, ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "[") {
			name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "["), "]")
			inBookmarks = name == "Bookmarks" || strings.HasPrefix(name, "Bookmarks_")
			folder = ""
			continue
		}
		if !inBookmarks {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "SubRep":
			folder = unescape(value, env)
		case "ImgNum":
		default:
			if s, ok := parseSession(key, value, env); ok && len(out) < maxSessions {
				s.Folder = folder
				out = append(out, s)
			}
		}
	}
	return out
}

// decode is the file as UTF-8: MobaXterm writes Windows-1252, but a file
// someone saved as UTF-8 is taken as it is.
func decode(data []byte) string {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(data) {
		return string(data)
	}
	if s, err := charmap.Windows1252.NewDecoder().Bytes(data); err == nil {
		return string(s)
	}
	return string(data)
}

func parseSession(name, value string, env Env) (Session, bool) {
	// What comes before the first # is " " or " ; logout".
	_, rest, ok := strings.Cut(value, "#")
	if !ok {
		return Session{}, false
	}
	_, rest, ok = strings.Cut(rest, "#") // past the icon
	if !ok {
		return Session{}, false
	}
	conn, _, _ := strings.Cut(rest, "#")
	f := strings.Split(conn, "%")
	field := func(i int) string {
		if i < len(f) {
			return unescape(f[i], env)
		}
		return ""
	}
	if field(fType) != typeSSH || field(fHost) == "" {
		return Session{}, false
	}
	s := Session{
		Name:            unescape(name, env),
		Host:            field(fHost),
		Port:            field(fPort),
		User:            field(fUser),
		X11:             field(fX11) == on,
		Compression:     field(fCompression) == on,
		AgentForwarding: field(fAgentFwd) == on,
		Command:         field(fCommand),
		Key:             field(fKey),
		ProxyHost:       field(fProxyHost),
		ProxyPort:       field(fProxyPort),
		ProxyUser:       field(fProxyUser),
		ProxyCommand:    field(fProxyCmd),
	}
	if s.User == "<default>" {
		s.User = ""
	}
	s.ProxyType, _ = strconv.Atoi(field(fProxyType))
	hosts, ports, users := list(field(fGateHosts)), list(field(fGatePorts)), list(field(fGateUsers))
	for i, h := range hosts {
		if h == "" {
			continue
		}
		hop := Hop{Host: h}
		if i < len(ports) {
			hop.Port = ports[i]
		}
		if i < len(users) {
			hop.User = users[i]
		}
		s.Gateways = append(s.Gateways, hop)
	}
	for _, k := range list(field(fGateKeys)) {
		if k != "" {
			s.GatewayKeys = true
		}
	}
	return s, true
}

// list splits one of MobaXterm's lists, which it separates with __PIPE__.
func list(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "|")
}

// unescape undoes what MobaXterm does to characters it uses itself.
var unescaper = strings.NewReplacer(
	"__PTVIRG__", ";",
	"__DBLQUO__", `"`,
	"__PIPE__", "|",
	"__PERCENT__", "%",
	"__DIEZE__", "#",
)

func unescape(s string, env Env) string {
	s = unescaper.Replace(s)
	if env.CurrentDrive != "" {
		s = strings.ReplaceAll(s, "_CurrentDrive_", env.CurrentDrive)
	}
	if env.ProfileDir != "" {
		s = strings.ReplaceAll(s, "_ProfileDir_", env.ProfileDir)
	}
	return s
}
