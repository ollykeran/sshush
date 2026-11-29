// Package sshconfig keeps a block of ~/.ssh/config: the keys to offer to which
// hosts, and the hosts sshush was told of. Nothing outside the block is ever
// changed, and the file as it was is kept as config.bak.
package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/secfile"
	ssh "golang.org/x/crypto/ssh"
)

const (
	begin = "# BEGIN sshush managed"
	end   = "# END sshush managed"
	// What follows the block would otherwise belong to the last host in it.
	closing = "Host *"

	ruleMark = "# sshush rule "
	hostMark = "# sshush host "
)

// Path is the user's ssh config.
func Path() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

// PubDir is where the public keys are written that the block names: ssh asks
// the agent for the private key of one.
func PubDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "sshush", "pub"), nil
}

// PubName is the name of the file a key is written to in PubDir.
func PubName(pub ssh.PublicKey) string {
	// A fingerprint is base64, two of whose characters cannot be in a name
	// everywhere.
	return strings.NewReplacer(":", "_", "/", "_", "+", "-").Replace(ssh.FingerprintSHA256(pub)) + ".pub"
}

// Rule is a key and the hosts it is for.
type Rule struct {
	Public  ssh.PublicKey
	Comment string
	Hosts   []string
}

// Host is a host sshush was told of.
type Host struct {
	Alias, HostName, User string
	Port                  int           // 0 for ssh's own
	Jump                  string        // a ProxyJump, or ""
	Public                ssh.PublicKey // nil for any
	Comment               string
}

var word = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:%\[\],+-]*$`)

// Check is why h cannot be written, or nil. What is in it may not be more than
// a word, so that it cannot be a setting of its own.
func (h Host) Check() error {
	if err := knownhosts.CheckPatterns([]string{h.Alias}); err != nil || strings.ContainsAny(h.Alias, "*?") {
		return fmt.Errorf("%q cannot be what a host is called", h.Alias)
	}
	for what, v := range map[string]string{"host name": h.HostName, "user": h.User, "jump host": h.Jump} {
		if v != "" && !word.MatchString(v) && !(what == "host name" && strings.Contains(v, "::")) {
			return fmt.Errorf("%q is not a %s", v, what)
		}
		if strings.ContainsAny(v, " \t\r\n\"'#") {
			return fmt.Errorf("%q is not a %s", v, what)
		}
	}
	if h.HostName == "" {
		return errors.New("the host's name or address is missing")
	}
	if h.Port < 0 || h.Port > 65535 {
		return fmt.Errorf("%d is not a port", h.Port)
	}
	return nil
}

// comment is s fit for a comment: on one line.
func comment(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s))
}

// identity is the lines that have ssh offer pub and no other key.
func identity(pub ssh.PublicKey) string {
	return "    IdentityFile ~/.config/sshush/pub/" + PubName(pub) + "\n    IdentitiesOnly yes\n"
}

func (r Rule) text() string {
	return strings.TrimRight(ruleMark+ssh.FingerprintSHA256(r.Public)+" "+comment(r.Comment), " ") + "\n" +
		"Host " + strings.Join(r.Hosts, " ") + "\n" + identity(r.Public)
}

func (h Host) text() string {
	s := hostMark + h.Alias + "\nHost " + h.Alias + "\n    HostName " + h.HostName + "\n"
	if h.User != "" {
		s += "    User " + h.User + "\n"
	}
	if h.Port != 0 {
		s += "    Port " + strconv.Itoa(h.Port) + "\n"
	}
	if h.Jump != "" {
		s += "    ProxyJump " + h.Jump + "\n"
	}
	if h.Public != nil {
		s += identity(h.Public)
	}
	return s
}

// chunk is a part of the block: what its first line marks it as, and its text.
type chunk struct{ mark, text string }

// split is text around its block, and the block's parts. The block is "" when
// there is none. One that does not end, or is there twice, is not for a program
// to guess at.
func split(text string) (before string, chunks []chunk, after string, found bool, err error) {
	lines := strings.SplitAfter(text, "\n")
	first, last := -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case begin:
			if first >= 0 {
				return "", nil, "", false, errors.New("it has the line \"" + begin + "\" twice; take one of them out")
			}
			first = i
		case end:
			if last >= 0 || first < 0 {
				return "", nil, "", false, errors.New("it has a line \"" + end + "\" with no block to end; take it out")
			}
			last = i
		}
	}
	if first < 0 {
		return text, nil, "", false, nil
	}
	if last < 0 {
		return "", nil, "", false, errors.New("it has the line \"" + begin + "\" but no \"" + end + "\"; put it back where the block ends")
	}
	cur := chunk{}
	for _, l := range lines[first+1 : last] {
		l = strings.TrimRight(l, "\r\n") + "\n"
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, ruleMark) || strings.HasPrefix(t, hostMark) {
			chunks = append(chunks, cur)
			cur = chunk{mark: t}
		}
		cur.text += l
	}
	chunks = append(chunks, cur)
	// The closing line is put back when the block is written.
	tail := &chunks[len(chunks)-1].text
	*tail = strings.TrimSuffix(strings.TrimRight(*tail, "\n")+"\n", "\n"+closing+"\n")
	if *tail == closing+"\n" {
		*tail = ""
	}
	chunks = slices.DeleteFunc(chunks, func(c chunk) bool { return strings.TrimSpace(c.text) == "" })
	return strings.Join(lines[:first], ""), chunks, strings.Join(lines[last+1:], ""), true, nil
}

// join is the file with chunks as its block, at the end when it has none yet:
// ssh takes the first value it finds, and the user's own comes first.
func join(before string, chunks []chunk, after string) string {
	if len(chunks) == 0 {
		return before + after
	}
	if before != "" && !strings.HasSuffix(before, "\n") {
		before += "\n"
	}
	s := before + begin + "\n"
	for _, c := range chunks {
		s += strings.TrimRight(c.text, "\n") + "\n"
	}
	return s + closing + "\n" + end + "\n" + after
}

// SetRules is text with rules in its block in place of those there.
func SetRules(text string, rules []Rule) (string, error) {
	before, chunks, after, _, err := split(text)
	if err != nil {
		return "", err
	}
	chunks = slices.DeleteFunc(chunks, func(c chunk) bool { return strings.HasPrefix(c.mark, ruleMark) })
	for _, r := range rules {
		if len(r.Hosts) == 0 {
			continue
		}
		if err := knownhosts.CheckPatterns(r.Hosts); err != nil {
			return "", err
		}
		chunks = append(chunks, chunk{ruleMark, r.text()})
	}
	return join(before, chunks, after), nil
}

// SetHost is text with h in its block, in place of one of that name.
func SetHost(text string, h Host) (string, error) {
	if err := h.Check(); err != nil {
		return "", err
	}
	before, chunks, after, _, err := split(text)
	if err != nil {
		return "", err
	}
	mark := hostMark + h.Alias
	c := chunk{mark, h.text()}
	if i := slices.IndexFunc(chunks, func(c chunk) bool { return c.mark == mark }); i >= 0 {
		chunks[i] = c
	} else {
		// Before the rules: what is said of one host comes before patterns.
		i := slices.IndexFunc(chunks, func(c chunk) bool { return strings.HasPrefix(c.mark, ruleMark) })
		if i < 0 {
			i = len(chunks)
		}
		chunks = slices.Insert(chunks, i, c)
	}
	return join(before, chunks, after), nil
}

// RemoveHost is text with the host of that name taken out of its block.
func RemoveHost(text, alias string) (string, error) {
	before, chunks, after, _, err := split(text)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(chunks, func(c chunk) bool { return c.mark == hostMark+alias })
	if i < 0 {
		return "", fmt.Errorf("sshush has put no host called %s there", alias)
	}
	return join(before, slices.Delete(chunks, i, i+1), after), nil
}

// RemoveAll is text with its block taken out.
func RemoveAll(text string) (string, error) {
	before, _, after, _, err := split(text)
	return before + after, err
}

// Hosts is the names of the hosts in text's block.
func Hosts(text string) []string {
	_, chunks, _, _, err := split(text)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range chunks {
		if a, ok := strings.CutPrefix(c.mark, hostMark); ok {
			out = append(out, a)
		}
	}
	return out
}

// Edit is a change to an ssh config that is yet to be made.
type Edit struct {
	Path string
	old  []byte
	new  []byte
	a, b string // both as text, for the diff
	keys []ssh.PublicKey
}

// Plan works out what change makes of the file at path, which need not be
// there. The keys are those the change names.
func Plan(path string, change func(text string) (string, error), keys ...ssh.PublicKey) (Edit, error) {
	f, err := config.ReadTextFile(path)
	if err != nil {
		return Edit{}, fmt.Errorf("%s: %w", path, err)
	}
	text, err := change(f.Text)
	if err != nil {
		return Edit{}, fmt.Errorf("%s: %w", path, err)
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Edit{}, err
	}
	e := Edit{Path: path, old: old, new: f.Bytes(text), a: f.Text, b: text, keys: keys}
	if text == f.Text {
		e.new = old
	}
	return e, nil
}

// Changes reports whether there is anything to change.
func (e Edit) Changes() bool { return !bytes.Equal(e.old, e.new) }

// ErrChangedSince reports that the file is no longer what the plan was made of.
var ErrChangedSince = errors.New("it was changed meanwhile; try again")

// Apply makes the change, writing out the keys it names first.
func (e Edit) Apply() error {
	now, err := os.ReadFile(e.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !bytes.Equal(now, e.old) {
		return fmt.Errorf("%s: %w", e.Path, ErrChangedSince)
	}
	if err := WriteKeys(e.keys...); err != nil {
		return err
	}
	if !e.Changes() {
		return nil
	}
	path := e.Path
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // a link into somebody's dotfiles stays one
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	if len(e.old) > 0 {
		if err := backUp(e.Path+".bak", e.old); err != nil {
			return fmt.Errorf("keep a copy of %s: %w", e.Path, err)
		}
	}
	tmp := path + ".sshush-tmp"
	if err := secfile.WriteFile(tmp, e.new); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// backUp writes data to path. A copy that was there the first time is kept, as
// it may not have been sshush's.
func backUp(path string, data []byte) error {
	first := path + ".old"
	if _, err := os.Stat(first); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(path, first); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return secfile.WriteFile(path, data)
}

// WriteKeys writes public keys to PubDir.
func WriteKeys(keys ...ssh.PublicKey) error {
	if len(keys) == 0 {
		return nil
	}
	dir, err := PubDir()
	if err != nil {
		return err
	}
	if err := secfile.MkdirAll(dir); err != nil {
		return err
	}
	for _, k := range keys {
		if err := secfile.WriteFile(filepath.Join(dir, PubName(k)), ssh.MarshalAuthorizedKey(k)); err != nil {
			return err
		}
	}
	return nil
}

// Diff is what becomes of the file, for the user to read: the lines that go and
// come. There is one place that changes.
func (e Edit) Diff() string {
	if e.a == e.b {
		return ""
	}
	a, b := strings.SplitAfter(e.a, "\n"), strings.SplitAfter(e.b, "\n")
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	var out strings.Builder
	write := func(mark string, ls []string) {
		for _, l := range ls {
			if l != "" {
				out.WriteString(mark + strings.TrimRight(l, "\r\n") + "\n")
			}
		}
	}
	write("- ", a[head:len(a)-tail])
	write("+ ", b[head:len(b)-tail])
	return out.String()
}
