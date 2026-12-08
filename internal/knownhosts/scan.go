package knownhosts

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

// scanAlgorithms are the kinds of host key Scan asks for, one connection each,
// as ssh-keyscan does.
var scanAlgorithms = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512,
}

// Dialer connects to addr, as net.Dialer.DialContext does.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Scan asks the host at addr, as host:port, for each kind of key it has, as
// ssh-keyscan does. Nothing is signed in to. It fails only when it got no key
// at all, and then with the first reason it could not connect.
func Scan(ctx context.Context, dial Dialer, addr string) ([]ssh.PublicKey, error) {
	found := make([]ssh.PublicKey, len(scanAlgorithms))
	errs := make([]error, len(scanAlgorithms))
	var wg sync.WaitGroup
	for i, alg := range scanAlgorithms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found[i], errs[i] = scanOne(ctx, dial, addr, alg)
		}()
	}
	wg.Wait()
	var out []ssh.PublicKey
	for _, k := range found {
		if k != nil && !slices.ContainsFunc(out, func(o ssh.PublicKey) bool { return bytes.Equal(o.Marshal(), k.Marshal()) }) {
			out = append(out, k)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	// A refused connection says more than a host that has no key of a kind.
	for _, err := range errs {
		var op *net.OpError
		if errors.As(err, &op) {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.Join(errs...)
}

func scanOne(ctx context.Context, dial Dialer, addr, alg string) (ssh.PublicKey, error) {
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	var key ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		HostKeyAlgorithms: []string{alg},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errors.New("that is all")
		},
	})
	if key == nil {
		return nil, err
	}
	return key, nil
}

// HostName is how known_hosts names the host at addr, host:port: without the
// port when it is 22.
func HostName(addr string) string { return xknownhosts.Normalize(addr) }

// Compare says what the entries say of host's key: Known when one has it,
// Changed when one has another key of its kind, and Unknown when none has a
// key of its kind. It goes by the names as written, and those hashed, but not
// by patterns: [Checker.Check] does those, and takes another kind of key as a
// change, which for a scan of every kind it is not.
func Compare(entries []Entry, host string, key ssh.PublicKey) Verdict {
	blob := key.Marshal()
	verdict := Unknown
	for _, e := range entries {
		if !e.Matches(host) {
			continue
		}
		switch {
		case e.Marker == "revoked" && bytes.Equal(e.Key.Marshal(), blob):
			return Revoked
		case e.Marker != "":
		case bytes.Equal(e.Key.Marshal(), blob):
			if verdict == Unknown {
				verdict = Known
			}
		case keyKind(e.Key) == keyKind(key):
			verdict = Changed
		}
	}
	return verdict
}

// keyKind is the kind of key, whatever it signs with: RSA's names differ.
func keyKind(k ssh.PublicKey) string {
	t := k.Type()
	if strings.HasPrefix(t, "ecdsa-sha2-") || t == ssh.KeyAlgoED25519 {
		return t
	}
	if t == ssh.KeyAlgoRSA || t == ssh.KeyAlgoRSASHA256 || t == ssh.KeyAlgoRSASHA512 {
		return ssh.KeyAlgoRSA
	}
	return t
}
