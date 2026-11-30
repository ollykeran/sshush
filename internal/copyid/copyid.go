// Package copyid lets a key in to a server, as ssh-copy-id does: it signs in
// and adds the key to ~/.ssh/authorized_keys there.
package copyid

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/knownhosts"
	ssh "golang.org/x/crypto/ssh"
)

// Target is where a key is to be let in.
type Target struct {
	User string
	Host string // a name or address
	Port int
	// KnownAs is what known_hosts calls the host when that is not Host.
	KnownAs string
}

// Addr is the target's address, to connect to.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// known is the target as known_hosts has it.
func (t Target) known() string {
	if t.KnownAs != "" {
		return t.KnownAs + ":22" // ssh leaves the port out of an alias
	}
	return t.Addr()
}

func (t Target) String() string {
	s := t.User + "@" + t.Host
	if t.Port != 22 {
		s += " port " + strconv.Itoa(t.Port)
	}
	return s
}

var (
	userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+\\-]*$`)
	hostName = regexp.MustCompile(`^[A-Za-z0-9_:][A-Za-z0-9_.:%-]*$`)
)

// ParseTarget reads [user@]host. The port, and the user, are left out when s
// does not say.
func ParseTarget(s string) (Target, error) {
	var t Target
	host := s
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		t.User, host = s[:i], s[i+1:]
		if !userName.MatchString(t.User) {
			return t, fmt.Errorf("%q is not a user name", t.User)
		}
	}
	if strings.HasPrefix(host, "[") || strings.Count(host, ":") == 1 {
		h, port, err := net.SplitHostPort(host)
		if err != nil {
			h, port = strings.Trim(host, "[]"), ""
		}
		if port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return t, fmt.Errorf("%q is not a port", port)
			}
			t.Port = n
		}
		host = h
	}
	if !hostName.MatchString(host) {
		return t, fmt.Errorf("%q is not user@host", s)
	}
	t.Host = host
	return t, nil
}

// Deployable is those of a key's hosts that are one host, and a server a user
// has a shell on.
func Deployable(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if _, err := ParseTarget(h); err != nil || strings.ContainsAny(h, "*?!") || forgeHost(h) {
			continue
		}
		out = append(out, h)
	}
	return out
}

func forgeHost(h string) bool {
	switch strings.ToLower(h) {
	case "github.com", "ssh.github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "ssh.dev.azure.com":
		return true
	}
	return false
}

// errProxied reports a host that ssh reaches through another.
var errProxied = errors.New("ssh config has it reached through another host (ProxyJump or ProxyCommand), which copy-id cannot do; run ssh-copy-id from that host instead")

// Resolve fills in what t leaves out: as ssh's config says, which sshG gives
// (what 'ssh -G' prints, or "" when there is no ssh to ask), else as ssh would.
func Resolve(t Target, sshG string) (Target, error) {
	get := map[string]string{}
	for line := range strings.Lines(sshG) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		if _, ok := get[k]; !ok {
			get[k] = v
		}
	}
	if (get["proxyjump"] != "" && get["proxyjump"] != "none") || (get["proxycommand"] != "" && get["proxycommand"] != "none") {
		return t, errProxied
	}
	if v := get["hostname"]; hostName.MatchString(v) {
		t.Host = v
	}
	if v := get["hostkeyalias"]; v != "none" && hostName.MatchString(v) {
		t.KnownAs = v
	}
	if t.User == "" && userName.MatchString(get["user"]) {
		t.User = get["user"]
	}
	if n, err := strconv.Atoi(get["port"]); err == nil && t.Port == 0 {
		t.Port = n
	}
	if t.Port == 0 {
		t.Port = 22
	}
	if t.User == "" {
		u, err := user.Current()
		if err != nil {
			return t, errors.New("say which user to sign in as: user@host")
		}
		t.User = u.Username[strings.LastIndexByte(u.Username, '\\')+1:] // less Windows' domain
	}
	return t, nil
}

// Options are how to sign in.
type Options struct {
	Target Target
	// Signers are the agent's keys to try first; nil for none.
	Signers func() ([]ssh.Signer, error)
	// Password asks for the user's password on the server.
	Password func() (string, error)
	// Answer asks what the server does, such as for a one-time code.
	Answer func(question string, echo bool) (string, error)
	// Trust asks whether a key nobody has recorded is the host's. It is not
	// asked about one that differs from what is recorded.
	Trust func(host string, key ssh.PublicKey) (bool, error)
	// KnownHosts are the files to check the host's key against. One that the
	// user trusts is added to the first.
	KnownHosts []string
	Timeout    time.Duration // to connect; 0 for 20 seconds
}

// Result is what became of a key.
type Result int

// The results.
const (
	Added Result = iota
	Present
)

// ErrNotTrusted reports that the user did not trust the host's key.
var ErrNotTrusted = errors.New("the host's key was not trusted")

// maxSignerTries leaves room within the 6 tries servers give by default.
const maxSignerTries = 5

// Copy lets pub in to the target.
func Copy(ctx context.Context, o Options, pub ssh.PublicKey, comment string) (Result, error) {
	if strings.Contains(pub.Type(), "-cert-v01@") {
		return 0, errors.New("a certificate is not let in by its key; the server trusts its authority")
	}
	client, err := signIn(ctx, o)
	if err != nil {
		return 0, err
	}
	defer client.Close()
	defer context.AfterFunc(ctx, func() { _ = client.Close() })()
	return install(client, pub, comment)
}

// signIn signs in with the agent's keys, and where they are not taken with what
// the user knows. That is on a connection of its own: the keys use up tries.
func signIn(ctx context.Context, o Options) (*ssh.Client, error) {
	checker, err := knownhosts.NewChecker(o.KnownHosts...)
	if err != nil {
		return nil, err
	}
	var methods [][]ssh.AuthMethod
	if o.Signers != nil {
		signers, err := o.Signers()
		if err == nil && len(signers) > 0 {
			methods = append(methods, []ssh.AuthMethod{ssh.PublicKeys(signers[:min(len(signers), maxSignerTries)]...)})
		}
	}
	var asked []ssh.AuthMethod
	if o.Answer != nil {
		asked = append(asked, ssh.KeyboardInteractive(func(_, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i, q := range questions {
				if i == 0 && strings.TrimSpace(instruction) != "" {
					q = strings.TrimSpace(instruction) + "\n" + q
				}
				a, err := o.Answer(q, echos[i])
				if err != nil {
					return nil, err
				}
				answers[i] = a
			}
			return answers, nil
		}))
	}
	if o.Password != nil {
		asked = append(asked, ssh.RetryableAuthMethod(ssh.PasswordCallback(o.Password), 3))
	}
	if len(asked) > 0 {
		methods = append(methods, asked)
	}
	if len(methods) == 0 {
		return nil, errors.New("there is nothing to sign in with")
	}
	var client *ssh.Client
	// What the first connection was shown must be what the second is.
	var trusted ssh.PublicKey
	for _, m := range methods {
		refused := false
		client, refused, err = connect(ctx, o, checker, m, &trusted)
		if err == nil || !refused {
			return client, err
		}
	}
	return nil, fmt.Errorf("%s did not let you in: %w", o.Target, err)
}

// connect signs in with methods. refused reports that the host was reached and
// known, and did not take them.
func connect(ctx context.Context, o Options, checker *knownhosts.Checker, methods []ssh.AuthMethod, trusted *ssh.PublicKey) (client *ssh.Client, refused bool, err error) {
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", o.Target.Addr())
	if err != nil {
		return nil, false, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	verified := false
	known := o.Target.known()
	c, chans, reqs, err := ssh.NewClientConn(conn, known, &ssh.ClientConfig{
		User:              o.Target.User,
		Auth:              methods,
		HostKeyAlgorithms: checker.Algorithms(known),
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			if err := checkHost(o, checker, known, remote, key, trusted); err != nil {
				return err
			}
			verified = true
			return nil
		},
	})
	if err != nil {
		_ = conn.Close()
		return nil, verified && strings.Contains(err.Error(), "unable to authenticate"), err
	}
	return ssh.NewClient(c, chans, reqs), false, nil
}

func checkHost(o Options, checker *knownhosts.Checker, known string, remote net.Addr, key ssh.PublicKey, trusted *ssh.PublicKey) error {
	if t := *trusted; t != nil {
		if string(t.Marshal()) == string(key.Marshal()) {
			return nil
		}
		return errors.New("the host showed another key than before")
	}
	switch checker.Check(known, remote, key) {
	case knownhosts.Known:
		*trusted = key
		return nil
	case knownhosts.Revoked:
		return fmt.Errorf("the host's key, %s, is marked as revoked in known_hosts", ssh.FingerprintSHA256(key))
	case knownhosts.Changed:
		return fmt.Errorf("the host's key, %s, is not the one in known_hosts: somebody may be posing as %s. "+
			"If it was really changed, take the old one out with 'sshush known-hosts remove'", ssh.FingerprintSHA256(key), o.Target.Host)
	}
	if o.Trust == nil {
		return ErrNotTrusted
	}
	yes, err := o.Trust(o.Target.Host, key)
	if err != nil {
		return err
	}
	if !yes {
		return ErrNotTrusted
	}
	if len(o.KnownHosts) > 0 {
		if err := knownhosts.Add(o.KnownHosts[0], known, key); err != nil {
			return fmt.Errorf("record the host's key: %w", err)
		}
	}
	*trusted = key
	return nil
}

// script adds the line it is given to authorized_keys, unless the key is there
// already, with what permissions sshd insists on. It is one line with no single
// quotes or backslashes in it, for whatever shell the user has there to pass on.
const script = `exec sh -c 'umask 077; cd || exit 1; IFS= read -r k || exit 1; b=$(printf "%s" "$k" | cut -d" " -f1,2); ` +
	`d=.ssh; f=$d/authorized_keys; mkdir -p $d || exit 1; ` +
	`if [ -f $f ] && grep -v "^[[:space:]]*#" $f | grep -qF "$b"; then r=present; else ` +
	`if [ -s $f ] && [ -n "$(tail -c1 $f)" ]; then echo >>$f || exit 1; fi; printf "%s" "$k" >>$f && echo >>$f || exit 1; r=added; fi; ` +
	`chmod 700 $d && chmod 600 $f || exit 1; ` +
	`if type restorecon >/dev/null 2>&1; then restorecon -F $d $f >/dev/null 2>&1; fi; echo sshush-$r'`

func install(client *ssh.Client, pub ssh.PublicKey, comment string) (Result, error) {
	session, err := client.NewSession()
	if err != nil {
		return 0, err
	}
	defer session.Close()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if c := strings.Join(strings.Fields(strings.Map(printable, comment)), " "); c != "" {
		line += " " + c
	}
	var out, said strings.Builder
	session.Stdin = strings.NewReader(line + "\n")
	session.Stdout, session.Stderr = &out, &said
	err = session.Run(script)
	switch {
	case err == nil && strings.Contains(out.String(), "sshush-added"):
		return Added, nil
	case err == nil && strings.Contains(out.String(), "sshush-present"):
		return Present, nil
	}
	if why := strings.Join(strings.Fields(strings.Map(printable, said.String())), " "); why != "" {
		return 0, fmt.Errorf("signed in, but the key was not added: %s", why)
	}
	if err != nil {
		return 0, fmt.Errorf("signed in, but the key was not added: %w", err)
	}
	return 0, errors.New("signed in, but the server has no shell that can add the key (one on Windows does not)")
}

// printable replaces what could end a line, or drive a terminal.
func printable(r rune) rune {
	if r < ' ' || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029 {
		return ' '
	}
	return r
}
