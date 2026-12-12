package tray

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/knownhosts"
	ssh "golang.org/x/crypto/ssh"
)

// Adding to known_hosts from the Known hosts page: a host is asked for its
// keys, as ssh-keyscan does, or lines are pasted. What it shows and asks is
// worked out here; hosts_windows.go asks it.

// The Add host keys dialog's own items.
const (
	idAddIntro = 1200 + iota
	idAddHostLabel
	idAddHost
	idAddAsk
	idAddHostError
	idAddLinesLabel
	idAddLines
	idAddLinesError
	idAddLinesOK
)

// hostsAddTemplate lays out the Add host keys dialog: a host to ask for its
// keys, and apart from it, lines to paste. Each has its own button and error
// line, so which way is meant is never a guess.
func hostsAddTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	static := func(id uint16, x, y, cx, cy int16, text string) dlgItem {
		return dlgItem{style: wsChild | wsVisible | ssNoPrefix, x: x, y: y, cx: cx, cy: cy, id: id, class: classStatic, text: text}
	}
	items := []dlgItem{
		static(idAddIntro, 10, 10, 260, 10, "Ask a host for its keys, as ssh-keyscan does."),
		{style: wsChild | wsVisible, x: 10, y: 28, cx: 28, cy: 10, id: idAddHostLabel, class: classStatic, text: "&Host:"},
		{style: stop | esAutoHScroll, exStyle: wsExClientEdge, x: 40, y: 26, cx: 176, cy: 14, id: idAddHost, class: classEdit},
		{style: stop | bsDefPush, x: 220, y: 26, cx: 50, cy: 14, id: idAddAsk, class: classButton, text: "&Ask…"},
		static(idAddHostError, 40, 43, 230, 18, ""),
		{style: wsChild | wsVisible, x: 10, y: 68, cx: 260, cy: 10, id: idAddLinesLabel, class: classStatic, text: "Or &paste lines from ssh-keyscan or another known_hosts:"},
		{style: stop | esMultiline | esAutoVScroll | wsVScroll, exStyle: wsExClientEdge, x: 10, y: 80, cx: 260, cy: 54, id: idAddLines, class: classEdit},
		static(idAddLinesError, 10, 139, 196, 18, ""),
		{style: stop, x: 210, y: 138, cx: 60, cy: 14, id: idAddLinesOK, class: classButton, text: "Add &lines…"},
		{style: stop, x: 220, y: 166, cx: 50, cy: 14, id: idCancel, class: classButton, text: "Cancel"},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 280, 188, "Add host keys", "Segoe UI", 9, items)
}

// maxAddShown is the most keys a question lists; the rest are counted.
const maxAddShown = 12

// readHostAddr reads the host to ask, as host:port.
func readHostAddr(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", errors.New("type the host to ask")
	}
	t, err := copyid.ParseTarget(text)
	if err != nil || strings.ContainsFunc(text, unicode.IsSpace) {
		return "", fmt.Errorf("%q is not a host, or host:port", audit.Clean(text))
	}
	if t.Port == 0 {
		t.Port = 22
	}
	return t.Addr(), nil
}

// readHostLines reads the entries of known_hosts lines pasted.
func readHostLines(text string) ([]knownhosts.Entry, error) {
	var entries []knownhosts.Entry
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue // ssh-keyscan's notes, if they were copied too
		}
		e, err := knownhosts.ParseLine([]byte(line))
		switch {
		case err != nil:
			// Not before: it would take a host's name for options.
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
				return nil, fmt.Errorf("line %d is a key without a host: put the host's name before it", n+1)
			}
			return nil, fmt.Errorf("line %d is not a line of known_hosts", n+1)
		case len(e.Hosts) == 0 || hasEmptyOrControl(e.Hosts):
			return nil, fmt.Errorf("line %d does not name a host", n+1)
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, errors.New("there are no keys in that")
	}
	return entries, nil
}

func hasEmptyOrControl(hosts []string) bool {
	for _, h := range hosts {
		if h == "" || strings.ContainsFunc(h, unicode.IsControl) {
			return true
		}
	}
	return false
}

// hostsAddPlan is what adding would do.
type hostsAddPlan struct {
	host string // the host asked, or "" for lines pasted
	add  []knownhosts.Entry
	// already counts the keys known_hosts has. changed are keys of a host
	// that has another of their kind; revoked, those it marks as revoked.
	already          int
	changed, revoked []knownhosts.Entry
}

// scanPlan is what adding the keys the host at addr showed would do. One that
// is not the key known_hosts has of its kind is not added: it is a warning.
func scanPlan(existing []knownhosts.Entry, addr string, keys []ssh.PublicKey) hostsAddPlan {
	name := knownhosts.HostName(addr)
	p := hostsAddPlan{host: name}
	for _, k := range keys {
		e := knownhosts.Entry{Hosts: []string{name}, Key: k}
		switch knownhosts.Compare(existing, name, k) {
		case knownhosts.Known:
			p.already++
		case knownhosts.Changed:
			p.changed = append(p.changed, e)
		case knownhosts.Revoked:
			p.revoked = append(p.revoked, e)
		default:
			p.add = append(p.add, e)
		}
	}
	return p
}

// pastePlan is what adding the entries pasted would do. They are added as
// they are, as the user chose them, but those there already are left out, and
// any that is not what known_hosts has for a host is said.
func pastePlan(existing, pasted []knownhosts.Entry) hostsAddPlan {
	var p hostsAddPlan
	for _, e := range pasted {
		if containsEntry(existing, e) || containsEntry(p.add, e) {
			p.already++
			continue
		}
		p.add = append(p.add, e)
		if e.Marker != "" || e.Hashed() {
			continue
		}
		for _, h := range e.Hosts {
			if knownhosts.Compare(existing, h, e.Key) == knownhosts.Changed {
				p.changed = append(p.changed, e)
				break
			}
		}
	}
	return p
}

func containsEntry(list []knownhosts.Entry, e knownhosts.Entry) bool {
	for _, o := range list {
		if sameEntry(o, e) {
			return true
		}
	}
	return false
}

// keyLines lists entries, a line each, as far as maxAddShown.
func keyLines(entries []knownhosts.Entry, withHost bool) string {
	var b strings.Builder
	for i, e := range entries {
		if i == maxAddShown {
			fmt.Fprintf(&b, "…and %d more\n", len(entries)-i)
			break
		}
		if withHost {
			b.WriteString(audit.Clean(e.Names()))
			if e.Marker != "" {
				b.WriteString("  @" + e.Marker)
			}
			b.WriteString("\n    ")
		}
		b.WriteString(hostKeyType(e.Key) + "  " + ssh.FingerprintSHA256(e.Key) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// question asks about adding, or is "" when there is nothing to add.
func (p hostsAddPlan) question() string {
	if len(p.add) == 0 {
		return ""
	}
	var text string
	if p.host != "" {
		host := audit.Clean(p.host)
		text = "Add " + plural(len(p.add), "key") + " for " + host + " to known_hosts?\n\n" + keyLines(p.add, false) +
			"\n\nThese are the keys that answered for " + host + " just now. Compare the fingerprints with those whoever runs it gave you: " +
			"anything between you and the host could have answered in its place."
	} else {
		text = "Add " + plural(len(p.add), "key") + " to known_hosts?\n\n" + keyLines(p.add, true)
	}
	if p.already > 0 {
		text += fmt.Sprintf("\n\n%s there already %s left as %s.", plural(p.already, "key"), isAre(p.already), itThem(p.already))
	}
	if len(p.changed) > 0 && p.host != "" {
		text += "\n\nNot added, as known_hosts has another key of its kind for the host:\n" + keyLines(p.changed, false)
	}
	if len(p.changed) > 0 && p.host == "" {
		text += fmt.Sprintf("\n\nFor %d of these, known_hosts has another key of the same kind for the host: ssh takes either after this.", len(p.changed))
	}
	if len(p.revoked) > 0 {
		text += "\n\nNot added, as known_hosts marks it as revoked:\n" + keyLines(p.revoked, false)
	}
	return text + "\n\nThe file as it is now is kept as known_hosts.old."
}

// outcome is what to say when nothing is added: a status, or a warning when
// the host's key is not the one known_hosts has.
func (p hostsAddPlan) outcome() (status, warning string) {
	host := audit.Clean(p.host)
	switch {
	case len(p.changed) > 0:
		return "Nothing added: the host's key is not the one in known_hosts.",
			"The key that answered for " + host + " is not the one in known_hosts:\n\n" + keyLines(p.changed, false) +
				"\n\nSomebody may be posing as the host. If its key was really changed and you know why, remove the old one, and then add it again."
	case len(p.revoked) > 0:
		return "Nothing added: known_hosts marks the host's key as revoked.",
			"known_hosts marks the key that answered for " + host + " as revoked:\n\n" + keyLines(p.revoked, false) +
				"\n\nIt was not added. Ask whoever runs the host why it still uses it."
	case p.host != "":
		return "known_hosts has every key " + host + " showed already.", ""
	}
	return "known_hosts has those keys already.", ""
}

// added says what was added.
func (p hostsAddPlan) added() string {
	if p.host != "" {
		return "Added " + plural(len(p.add), "key") + " for " + audit.Clean(p.host) + " to known_hosts."
	}
	return "Added " + plural(len(p.add), "key") + " to known_hosts."
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func itThem(n int) string {
	if n == 1 {
		return "it is"
	}
	return "they are"
}
