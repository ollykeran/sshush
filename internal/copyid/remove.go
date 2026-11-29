package copyid

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ssh "golang.org/x/crypto/ssh"
)

// ErrAbsent reports a key that is not let in where it was to be removed.
var ErrAbsent = errors.New("the key is not let in there")

// removeScript takes the key it is given out of authorized_keys. The file is
// written in place, so it stays the link, or has the permissions, it did; until
// it is whole a copy is beside it. Like script it is one line with no single
// quotes or backslashes.
const removeScript = `exec sh -c 'umask 077; cd || exit 1; IFS= read -r k || exit 1; [ -n "$k" ] || exit 1; f=.ssh/authorized_keys; ` +
	`if ! [ -f $f ] || ! grep -qF "$k" $f; then echo sshush-absent; exit 0; fi; ` +
	`t=$f.sshush-$$; grep -vF "$k" $f >$t; [ $? -le 1 ] || { rm -f $t; exit 1; }; ` +
	`cp $f $f.sshush-old && cat $t >$f || { cp $f.sshush-old $f; rm -f $t; exit 1; }; ` +
	`rm -f $t $f.sshush-old; echo sshush-removed'`

// Remove takes pub out of those let in to the target. The signers in o must not
// be pub's: that another key, or the password, lets the user in is what makes
// it safe to remove.
func Remove(ctx context.Context, o Options, pub ssh.PublicKey) error {
	if o.Signers != nil {
		signers := o.Signers
		o.Signers = func() ([]ssh.Signer, error) {
			all, err := signers()
			var others []ssh.Signer
			for _, s := range all {
				if string(baseOf(s.PublicKey()).Marshal()) != string(pub.Marshal()) {
					others = append(others, s)
				}
			}
			return others, err
		}
	}
	client, err := signIn(ctx, o)
	if err != nil {
		return err
	}
	defer client.Close()
	defer context.AfterFunc(ctx, func() { _ = client.Close() })()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	// Without its comment, which may be another there.
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	var out, said strings.Builder
	session.Stdin = strings.NewReader(line + "\n")
	session.Stdout, session.Stderr = &out, &said
	err = session.Run(removeScript)
	switch {
	case err == nil && strings.Contains(out.String(), "sshush-removed"):
		return nil
	case err == nil && strings.Contains(out.String(), "sshush-absent"):
		return ErrAbsent
	}
	if why := strings.Join(strings.Fields(strings.Map(printable, said.String())), " "); why != "" {
		return fmt.Errorf("signed in, but the key was not removed: %s", why)
	}
	if err != nil {
		return fmt.Errorf("signed in, but the key was not removed: %w", err)
	}
	return errors.New("signed in, but the server has no shell that can remove the key (one on Windows does not)")
}

// baseOf is the key of a certificate, else the key itself.
func baseOf(k ssh.PublicKey) ssh.PublicKey {
	if c, ok := k.(*ssh.Certificate); ok {
		return c.Key
	}
	return k
}
