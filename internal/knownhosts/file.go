package knownhosts

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/ollykeran/sshush/internal/secfile"
	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

// Entry is a line of a known_hosts file that names a host's key.
type Entry struct {
	Line   int    // from 1
	Marker string // "", "cert-authority" or "revoked"
	// Hosts are the names as the file has them. Those that are hashed cannot
	// be read, only compared with; see [Entry.Matches].
	Hosts   []string
	Key     ssh.PublicKey
	Comment string
}

// Hashed reports whether the entry's names cannot be read.
func (e Entry) Hashed() bool {
	return len(e.Hosts) > 0 && strings.HasPrefix(e.Hosts[0], "|")
}

// Names is the entry's hosts, for people.
func (e Entry) Names() string {
	if e.Hashed() {
		return "(hashed)"
	}
	return strings.Join(e.Hosts, ", ")
}

// Matches reports whether the entry is one for the host itself, rather than
// for a pattern that covers it.
func (e Entry) Matches(host string) bool {
	host = xknownhosts.Normalize(host)
	return slices.ContainsFunc(e.Hosts, func(h string) bool {
		return strings.EqualFold(h, host) || hashMatches(h, strings.ToLower(host))
	})
}

// hashMatches reports whether hashed, as HashKnownHosts writes names, is host.
func hashMatches(hashed, host string) bool {
	parts := strings.Split(hashed, "|")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "1" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))
	return hmac.Equal(mac.Sum(nil), want)
}

// Parse returns the entries in data. Lines that are not one are passed over:
// one that does not parse must not hide the rest.
func Parse(data []byte) []Entry {
	var out []Entry
	n := 0
	for line := range bytes.Lines(data) {
		n++
		if e, err := ParseLine(line); err == nil {
			e.Line = n
			out = append(out, e)
		}
	}
	return out
}

// ParseLine reads one line of known_hosts. Unlike ssh.ParseKnownHosts it
// takes a comment of more than one word, as OpenSSH does.
func ParseLine(line []byte) (Entry, error) {
	marker, hosts, key, comment, _, err := ssh.ParseKnownHosts(line)
	if err == nil {
		return Entry{Marker: marker, Hosts: hosts, Key: key, Comment: comment}, nil
	}
	fields := strings.Fields(string(line))
	n := 3 // hosts, kind of key, key
	if len(fields) > 0 && strings.HasPrefix(fields[0], "@") {
		n++
	}
	if len(fields) <= n {
		return Entry{}, err
	}
	e, again := ParseLine([]byte(strings.Join(fields[:n], " ")))
	if again != nil {
		return Entry{}, err
	}
	e.Comment = strings.Join(fields[n:], " ")
	return e, nil
}

// Path is the user's known_hosts file.
func Path() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// List returns the entries in the file at path; none when there is no file.
func List(path string) ([]Entry, error) {
	data, err := read(path)
	return Parse(data), err
}

func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// Remove takes out the lines of the file at path that are for host, as
// ssh-keygen -R does: a line that also has other names goes whole, and
// authorities, revoked keys and patterns stay. The file as it was is kept
// beside it with .old after its name. It returns what it removed.
func Remove(path, host string) ([]Entry, error) {
	return remove(path, func(e Entry) bool { return e.Marker == "" && e.Matches(host) })
}

// RemoveEntry takes the entry out of the file at path, and reports whether it
// was still there. It is compared by what it says, as the file may have
// changed since it was listed.
func RemoveEntry(path string, gone Entry) (bool, error) {
	n, err := RemoveEntries(path, []Entry{gone})
	return n > 0, err
}

// RemoveEntries takes the entries out of the file at path, in one change, and
// returns how many were still there. Each takes out one line that says what it
// says, as the file may have changed since they were listed.
func RemoveEntries(path string, gone []Entry) (int, error) {
	done := make([]bool, len(gone))
	got, err := remove(path, func(e Entry) bool {
		for i, g := range gone {
			if !done[i] && e.Marker == g.Marker && slices.Equal(e.Hosts, g.Hosts) && bytes.Equal(e.Key.Marshal(), g.Key.Marshal()) {
				done[i] = true
				return true
			}
		}
		return false
	})
	return len(got), err
}

func remove(path string, drop func(Entry) bool) ([]Entry, error) {
	data, err := read(path)
	if err != nil {
		return nil, err
	}
	var removed []Entry
	for _, e := range Parse(data) {
		if drop(e) {
			removed = append(removed, e)
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	var kept []byte
	n := 0
	for line := range bytes.Lines(data) {
		n++
		if !slices.ContainsFunc(removed, func(e Entry) bool { return e.Line == n }) {
			kept = append(kept, line...)
		}
	}
	if err := secfile.WriteFile(path+".old", data); err != nil {
		return nil, fmt.Errorf("keep a copy of known_hosts: %w", err)
	}
	return removed, replace(path, kept)
}

// replace writes data over the file at path, which may be a link to it, by way
// of a file beside it, so that a failure leaves the old one whole.
func replace(path string, data []byte) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	tmp := path + ".sshush-tmp"
	if err := secfile.WriteFile(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Add adds host's key to the file at path, making it if need be.
func Add(path, host string, key ssh.PublicKey) error {
	data, err := read(path)
	if err != nil {
		return err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	return replace(path, append(data, xknownhosts.Line([]string{host}, key)+"\n"...))
}

// Text is the entry as a line of known_hosts, without its line break.
func (e Entry) Text() string {
	line := strings.Join(e.Hosts, ",") + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e.Key)))
	if e.Marker != "" {
		line = "@" + e.Marker + " " + line
	}
	// A comment of more than one word is left out: ssh takes it, but not
	// every program that reads the file does.
	if c := strings.TrimSpace(e.Comment); c != "" && !strings.ContainsFunc(c, unicode.IsSpace) {
		line += " " + c
	}
	return line
}

// Append adds the entries to the end of the file at path, making it if need
// be. The file as it was is kept beside it with .old after its name.
func Append(path string, entries []Entry) error {
	data, err := read(path)
	if err != nil {
		return err
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	if len(data) > 0 {
		if err := secfile.WriteFile(path+".old", data); err != nil {
			return fmt.Errorf("keep a copy of known_hosts: %w", err)
		}
	}
	out := slices.Clone(data)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	for _, e := range entries {
		out = append(out, e.Text()+"\n"...)
	}
	return replace(path, out)
}

// Verdict is what known_hosts says of a host's key.
type Verdict int

// The verdicts. Anything but Known and Unknown is a reason not to connect.
const (
	Known   Verdict = iota
	Unknown         // nothing is recorded for the host
	Changed         // another key is recorded for it
	Revoked
)

// Checker checks hosts' keys against known_hosts files.
type Checker struct {
	callback ssh.HostKeyCallback
	entries  []Entry
}

// Files are the files ssh checks by default, the user's first.
func Files() []string {
	var out []string
	if p, err := Path(); err == nil {
		out = append(out, p, p+"2")
	}
	dir := "/etc/ssh"
	if d := os.Getenv("ProgramData"); d != "" {
		dir = filepath.Join(d, "ssh")
	}
	return append(out, filepath.Join(dir, "ssh_known_hosts"), filepath.Join(dir, "ssh_known_hosts2"))
}

// NewChecker reads files; those that are not there are passed over, as are
// lines that do not parse, as ssh does.
func NewChecker(files ...string) (*Checker, error) {
	c := &Checker{}
	var good []byte
	for _, f := range files {
		data, err := read(f)
		if err != nil {
			return nil, err
		}
		for line := range bytes.Lines(data) {
			if _, _, _, _, _, err := ssh.ParseKnownHosts(line); err == nil {
				good = append(append(good, bytes.TrimRight(line, "\r\n")...), '\n')
			}
		}
	}
	c.entries = Parse(good)
	// The package reads only files.
	tmp, err := os.CreateTemp("", "sshush-known-hosts-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(good)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return nil, err
	}
	c.callback, err = xknownhosts.New(tmp.Name())
	return c, err
}

// Check says what is known of the key that host, as host:port, showed.
func (c *Checker) Check(host string, remote net.Addr, key ssh.PublicKey) Verdict {
	err := c.callback(host, remote, key)
	var keyErr *xknownhosts.KeyError
	var revoked *xknownhosts.RevokedError
	switch {
	case err == nil:
		return Known
	case errors.As(err, &revoked):
		return Revoked
	case errors.As(err, &keyErr) && len(keyErr.Want) == 0:
		return Unknown
	}
	return Changed
}

// For is the entries recorded for host itself.
func (c *Checker) For(host string) []Entry {
	var out []Entry
	for _, e := range c.entries {
		if e.Marker == "" && e.Matches(host) {
			out = append(out, e)
		}
	}
	return out
}

// Algorithms is the host key algorithms to ask host for: those of the keys
// recorded for it first, so that it does not show one nobody has seen.
func (c *Checker) Algorithms(host string) []string {
	supported := ssh.SupportedAlgorithms().HostKeys
	var out []string
	for _, e := range c.For(host) {
		types := []string{e.Key.Type()}
		if e.Key.Type() == ssh.KeyAlgoRSA {
			types = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
		for _, t := range types {
			if slices.Contains(supported, t) && !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	// A certificate is only worth asking for when there is an authority to
	// check it with.
	authority := slices.ContainsFunc(c.entries, func(e Entry) bool { return e.Marker == "cert-authority" })
	for _, t := range supported {
		if (authority || !strings.Contains(t, "-cert-")) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// FetchKey asks the host at the far end of conn, known as host:port, for its
// key, and says what is known of it. Nothing is signed in to, and conn is
// closed.
func (c *Checker) FetchKey(conn net.Conn, host string) (ssh.PublicKey, Verdict, error) {
	defer conn.Close()
	var key ssh.PublicKey
	verdict := Unknown
	_, _, _, err := ssh.NewClientConn(conn, host, &ssh.ClientConfig{
		HostKeyAlgorithms: c.Algorithms(host),
		HostKeyCallback: func(h string, remote net.Addr, k ssh.PublicKey) error {
			key, verdict = k, c.Check(h, remote, k)
			return errors.New("that is all")
		},
	})
	if key == nil {
		return nil, Unknown, err
	}
	return key, verdict, nil
}

// Names is what the user's known_hosts calls the host with this key, as
// [host]:port where the port is not 22. Hashed names cannot be read, but those
// among candidates are recognised.
func Names(key ssh.PublicKey, candidates []string) []string {
	path, err := Path()
	if err != nil {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxSize {
		return nil
	}
	data, err := read(path)
	if err != nil {
		return nil
	}
	return namesIn(data, key, candidates)
}

func namesIn(data []byte, key ssh.PublicKey, candidates []string) []string {
	var out []string
	add := func(n string) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	blob := key.Marshal()
	cert, _ := key.(*ssh.Certificate)
	for _, e := range Parse(data) {
		switch {
		case e.Marker == "cert-authority" && cert != nil && bytes.Equal(e.Key.Marshal(), cert.SignatureKey.Marshal()):
			for _, p := range cert.ValidPrincipals {
				if cert.CertType == ssh.HostCert && new(ssh.CertChecker).CheckCert(p, cert) == nil {
					add(strings.ToLower(p))
				}
			}
		case e.Marker == "" && bytes.Equal(e.Key.Marshal(), blob):
			for _, h := range e.Hosts {
				if !strings.HasPrefix(h, "|") {
					if !strings.ContainsAny(h, "*?!") {
						add(strings.ToLower(h))
					}
					continue
				}
				for _, c := range candidates {
					if n := strings.ToLower(xknownhosts.Normalize(c)); hashMatches(h, n) {
						add(n)
					}
				}
			}
		}
	}
	return out
}

// maxPatterns is the most host patterns one key can have.
const maxPatterns = 64

// CheckPatterns is why hosts cannot be the host names, or patterns of them,
// that a key is for, or nil.
func CheckPatterns(hosts []string) error {
	if len(hosts) > maxPatterns {
		return fmt.Errorf("%d hosts are too many; the most is %d", len(hosts), maxPatterns)
	}
	for _, h := range hosts {
		// They go into ssh's config as they are, so what means something there
		// is left out.
		bad := func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"'\\#!,=", r) }
		if h == "" || len(h) > 255 || h[0] == '-' || strings.ContainsFunc(h, bad) {
			return fmt.Errorf("%q is not a host name or pattern", h)
		}
	}
	return nil
}
