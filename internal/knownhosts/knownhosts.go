// Package knownhosts names hosts by their keys, from the user's known_hosts.
package knownhosts

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// maxSize is the most of the file that is read.
const maxSize = 4 << 20

// Name is the name the user's known_hosts gives the host with this key, or ""
// when it gives none. A name that is hashed there cannot be read back.
func Name(key ssh.PublicKey) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize))
	if err != nil {
		return ""
	}
	return nameIn(data, key)
}

func nameIn(data []byte, key ssh.PublicKey) string {
	want := key.Marshal()
	for line := range bytes.Lines(data) {
		// A line at a time: one that does not parse must not hide the rest.
		marker, hosts, pub, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || marker != "" || !bytes.Equal(pub.Marshal(), want) {
			continue
		}
		for _, h := range hosts {
			if h == "" || strings.HasPrefix(h, "|") || strings.ContainsAny(h, "*?!") {
				continue
			}
			if rest, ok := strings.CutPrefix(h, "["); ok {
				return strings.Replace(rest, "]", "", 1)
			}
			return h
		}
	}
	return ""
}
