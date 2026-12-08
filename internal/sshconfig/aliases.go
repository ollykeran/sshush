package sshconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/config"
)

// Alias is a host that an ssh config names, and can be connected to by that.
type Alias struct {
	Name string
	// HostName is where it is, as far as the config says in the same place;
	// else Name.
	HostName string
}

const (
	// maxIncludes is how deep files may include others, as ssh has it.
	maxIncludes = 16
	// maxFiles and maxAliases bound what is read for a menu.
	maxFiles   = 64
	maxAliases = 500
)

// Aliases is the hosts that the ssh config at path, and the files it includes,
// name: no patterns, and nothing that Match decides. A name that is not plainly
// one is left out too, since it is to be given to programs. A file that cannot
// be read names none. It also returns the files it looked at.
func Aliases(path string) (found []Alias, files []string) {
	return AliasesIn(path, PathMap{})
}

// PathMap says where the paths an ssh config of another system names are, as
// this one sees them: a WSL distro's are under \\wsl.localhost\<distro>. A
// relative Include there is of ~/.ssh, as ssh has it for a user's config,
// wherever the file itself is. Its zero value is this system.
type PathMap struct {
	Root string // where the other system's / is
	Home string // the home folder there, as it names it: /home/me
}

// AliasesIn is [Aliases] of a config whose Include lines name paths of the
// system m maps.
func AliasesIn(path string, m PathMap) (found []Alias, files []string) {
	r := aliasReader{dir: filepath.Dir(path), m: m}
	r.file(path, 0)
	return r.found, r.files
}

type aliasReader struct {
	dir   string // what Include is relative to
	m     PathMap
	files []string
	found []Alias
	// names is the hosts of the Host line that applies.
	names []string
}

func (r *aliasReader) file(path string, depth int) {
	if depth > maxIncludes || len(r.files) >= maxFiles || slices.Contains(r.files, path) {
		return
	}
	r.files = append(r.files, path)
	f, err := config.ReadTextFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(f.Text, "\n") {
		key, args := directive(line)
		switch key {
		case "host":
			r.host(args)
		case "match":
			r.names = nil
		case "hostname":
			if len(args) > 0 {
				r.hostName(args[0])
			}
		case "include":
			// What is included is as if it were written here.
			names := r.names
			for _, a := range args {
				for _, p := range r.included(a) {
					r.file(p, depth+1)
					r.names = names
				}
			}
		}
	}
}

func (r *aliasReader) host(args []string) {
	r.names = nil
	for _, a := range args {
		if a == "" || a[0] == '-' || strings.ContainsAny(a, "*?!,") || !word.MatchString(a) {
			continue
		}
		r.names = append(r.names, a)
		if len(r.found) < maxAliases && !slices.ContainsFunc(r.found, func(f Alias) bool { return f.Name == a }) {
			r.found = append(r.found, Alias{a, a})
		}
	}
}

func (r *aliasReader) hostName(to string) {
	for i, f := range r.found {
		// The first that is said of a host is what holds.
		if f.HostName == f.Name && slices.Contains(r.names, f.Name) {
			r.found[i].HostName = strings.ReplaceAll(to, "%h", f.Name)
		}
	}
}

// included is the files an Include of pattern is of.
func (r *aliasReader) included(pattern string) []string {
	if r.m.Root != "" {
		switch rest, home := strings.CutPrefix(pattern, "~/"); {
		case home:
			pattern = filepath.Join(r.m.Root, filepath.FromSlash(r.m.Home), filepath.FromSlash(rest))
		case strings.HasPrefix(pattern, "/"):
			pattern = filepath.Join(r.m.Root, filepath.FromSlash(pattern))
		default:
			pattern = filepath.Join(r.m.Root, filepath.FromSlash(r.m.Home), ".ssh", filepath.FromSlash(pattern))
		}
		paths, _ := filepath.Glob(pattern)
		return paths
	}
	if rest, ok := strings.CutPrefix(filepath.ToSlash(pattern), "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		pattern = filepath.Join(home, rest)
	} else if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(r.dir, pattern)
	}
	paths, _ := filepath.Glob(pattern)
	return paths
}

// directive splits a line of an ssh config into its keyword, in lower case, and
// arguments, which may be in double quotes.
func directive(line string) (key string, args []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), nil
	}
	key, line = strings.ToLower(line[:i]), strings.TrimLeft(line[i:], " \t")
	line = strings.TrimLeft(strings.TrimPrefix(line, "="), " \t")
	for line != "" && line[0] != '#' {
		var arg string
		if line[0] == '"' {
			end := strings.IndexByte(line[1:], '"')
			if end < 0 {
				return key, args // ssh refuses such a file
			}
			arg, line = line[1:1+end], line[end+2:]
		} else if i := strings.IndexAny(line, " \t"); i >= 0 {
			arg, line = line[:i], line[i:]
		} else {
			arg, line = line, ""
		}
		args = append(args, arg)
		line = strings.TrimLeft(line, " \t")
	}
	return key, args
}
