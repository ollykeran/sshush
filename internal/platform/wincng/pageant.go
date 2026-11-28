package wincng

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// PageantSource is a .ppk file found where PuTTY or Pageant refers to it,
// and where that was.
type PageantSource struct {
	Path string
	// From says where it was found, for display: a PuTTY session, a
	// Startup shortcut, a Run entry.
	From string
}

// ShellLink is what [ParseShellLink] reads from a Windows shortcut (.lnk).
type ShellLink struct {
	Target    string // the program, from the link's local path or relative path
	Arguments string
}

// ParseShellLink reads the target and arguments of a Windows shortcut file,
// following [MS-SHLLINK]. It only reads what it needs and ignores the rest.
func ParseShellLink(data []byte) (ShellLink, error) {
	const headerSize = 0x4C
	if len(data) < headerSize || binary.LittleEndian.Uint32(data) != headerSize {
		return ShellLink{}, errors.New("wincng: not a shortcut file")
	}
	flags := binary.LittleEndian.Uint32(data[0x14:])
	const (
		hasIDList    = 1 << 0
		hasLinkInfo  = 1 << 1
		hasName      = 1 << 2
		hasRelPath   = 1 << 3
		hasWorkDir   = 1 << 4
		hasArguments = 1 << 5
		isUnicode    = 1 << 7
	)
	off := headerSize
	short := errors.New("wincng: shortcut file is truncated")
	if flags&hasIDList != 0 {
		if off+2 > len(data) {
			return ShellLink{}, short
		}
		off += 2 + int(binary.LittleEndian.Uint16(data[off:]))
	}
	var link ShellLink
	if flags&hasLinkInfo != 0 {
		if off+4 > len(data) {
			return ShellLink{}, short
		}
		size := int(binary.LittleEndian.Uint32(data[off:]))
		if size < 0x1C || off+size > len(data) {
			return ShellLink{}, short
		}
		info := data[off : off+size]
		const volumeIDAndLocalBasePath = 1
		if binary.LittleEndian.Uint32(info[8:])&volumeIDAndLocalBasePath != 0 {
			if p := int(binary.LittleEndian.Uint32(info[16:])); p < len(info) {
				end := p
				for end < len(info) && info[end] != 0 {
					end++
				}
				link.Target = string(info[p:end])
			}
		}
		off += size
	}
	readString := func() (string, error) {
		if off+2 > len(data) {
			return "", short
		}
		n := int(binary.LittleEndian.Uint16(data[off:]))
		off += 2
		if flags&isUnicode == 0 {
			if off+n > len(data) {
				return "", short
			}
			s := string(data[off : off+n])
			off += n
			return s, nil
		}
		if off+2*n > len(data) {
			return "", short
		}
		u := make([]uint16, n)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(data[off+2*i:])
		}
		off += 2 * n
		return string(utf16.Decode(u)), nil
	}
	for _, f := range []uint32{hasName, hasRelPath, hasWorkDir, hasArguments} {
		if flags&f == 0 {
			continue
		}
		s, err := readString()
		if err != nil {
			return ShellLink{}, err
		}
		switch f {
		case hasRelPath:
			if link.Target == "" {
				link.Target = s
			}
		case hasArguments:
			link.Arguments = s
		}
	}
	return link, nil
}

// IsPageant reports whether program names Pageant's executable.
func IsPageant(program string) bool {
	return strings.EqualFold(filepath.Base(strings.ReplaceAll(program, `\`, "/")), "pageant.exe") ||
		strings.EqualFold(filepath.Base(strings.ReplaceAll(program, `\`, "/")), "pageant")
}

// SplitCommandLine splits a Windows command line into arguments, with the
// quoting rules programs built with the Microsoft C runtime follow.
func SplitCommandLine(s string) []string {
	var (
		args    []string
		cur     strings.Builder
		inQuote bool
		have    bool
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n++
				i++
			}
			if i < len(s) && s[i] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
				} else {
					inQuote = !inQuote
				}
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i--
			}
			have = true
		case c == '"':
			inQuote = !inQuote
			have = true
		case (c == ' ' || c == '\t') && !inQuote:
			if have {
				args = append(args, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
			have = true
		}
	}
	if have {
		args = append(args, cur.String())
	}
	return args
}

// PPKArguments returns the .ppk files among a Pageant command line's
// arguments.
func PPKArguments(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.HasSuffix(strings.ToLower(a), ".ppk") {
			out = append(out, a)
		}
	}
	return out
}

// dedupe drops sources whose path was already seen, comparing paths the way
// Windows does (case-insensitively).
func dedupe(in []PageantSource) []PageantSource {
	seen := map[string]bool{}
	var out []PageantSource
	for _, s := range in {
		k := strings.ToLower(filepath.Clean(s.Path))
		if s.Path == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}
