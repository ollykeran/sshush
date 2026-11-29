package wincng

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// puttySessions is where PuTTY keeps its saved sessions, under HKCU.
const puttySessions = `Software\SimonTatham\PuTTY\Sessions`

// FindPageantKeys lists the .ppk files PuTTY and Pageant refer to: each
// saved PuTTY session's private key, and the files a Pageant in the Startup
// folder or the Run key loads at logon. Pageant itself keeps no store, so
// this is where its keys are found. Files are listed once, whether or not
// they exist.
func FindPageantKeys() []PageantSource {
	var out []PageantSource
	if k, err := registry.OpenKey(registry.CURRENT_USER, puttySessions, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, name := range names {
			s, err := registry.OpenKey(registry.CURRENT_USER, puttySessions+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			if v, _, err := s.GetStringValue("PublicKeyFile"); err == nil && strings.TrimSpace(v) != "" {
				out = append(out, PageantSource{Path: v, From: "PuTTY session " + unescapeSession(name)})
			}
			s.Close()
		}
	}
	if dir := os.Getenv("APPDATA"); dir != "" {
		startup := filepath.Join(dir, `Microsoft\Windows\Start Menu\Programs\Startup`)
		links, _ := filepath.Glob(filepath.Join(startup, "*.lnk"))
		for _, l := range links {
			data, err := os.ReadFile(l)
			if err != nil {
				continue
			}
			link, err := ParseShellLink(data)
			if err != nil || !IsPageant(link.Target) {
				continue
			}
			for _, p := range PPKArguments(SplitCommandLine(link.Arguments)) {
				out = append(out, PageantSource{Path: p, From: "Startup shortcut " + filepath.Base(l)})
			}
		}
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE); err == nil {
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			args := SplitCommandLine(v)
			if len(args) == 0 || !IsPageant(args[0]) {
				continue
			}
			for _, p := range PPKArguments(args[1:]) {
				out = append(out, PageantSource{Path: p, From: "Run entry " + n})
			}
		}
		k.Close()
	}
	return dedupe(out)
}

// PuTTYSessions is the names of PuTTY's saved sessions.
func PuTTYSessions() []string {
	k, err := registry.OpenKey(registry.CURRENT_USER, puttySessions, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	for i, n := range names {
		names[i] = unescapeSession(n)
	}
	return names
}

// unescapeSession undoes PuTTY's %XX escaping of session names.
func unescapeSession(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if name[i] == '%' && i+2 < len(name) {
			if c, err := strconv.ParseUint(name[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(name[i])
	}
	return b.String()
}
