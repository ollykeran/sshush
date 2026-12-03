package tray

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
)

// The Known hosts page lists the hosts in known_hosts, and takes one out whose
// key has changed. The actions on a key that are about hosts, and those that
// give it to a site or to git, are here too. What they show is worked out here,
// so it is tested on every OS; hosts_windows.go draws it.

// Known hosts page item IDs, and its tab's, apart from the other pages'.
const (
	idMainTabHosts = 1100 + iota
	idHostsFilterLabel
	idHostsFilter
	idHostsRefresh
	idHostsList
	idHostsCaption
	idHostsRemove
)

// The list's context menu: what can be done with a key elsewhere.
const (
	idMenuDeploy = 1150 + iota
	idMenuGitHub
	idMenuGitLab
	idMenuSigning
	idMenuHosts
	idMenuSSHHost
)

// The ssh config form's own items.
const (
	idFormAliasLabel = 1180 + iota
	idFormAlias
	idFormHostLabel
	idFormHost
	idFormUserLabel
	idFormUser
	idFormPortLabel
	idFormPort
	idFormJumpLabel
	idFormJump
)

// hostsPage holds every control on the Known hosts page.
var hostsPage = func() map[uint16]bool {
	m := map[uint16]bool{}
	for id := uint16(idHostsFilterLabel); id <= idHostsRemove; id++ {
		m[id] = true
	}
	return m
}()

// hostsColumns heads the list; hostsRow fills it in this order.
var hostsColumns = []string{"Host", "Key", "Fingerprint", "Line"}

const hostsCaption = "Remove a host when ssh says its identification has changed and you know why. ssh asks about the new key the next time."

// hostKeyType names a host's key as the Keys page names keys.
func hostKeyType(key ssh.PublicKey) string {
	return keyTypeLabel(vaultops.IdentityView{KeyType: key.Type(), PublicKey: key.Marshal()})
}

func hostsRow(e knownhosts.Entry) []string {
	name := audit.Clean(e.Names())
	if e.Marker != "" {
		name += "  @" + e.Marker
	}
	return []string{name, hostKeyType(e.Key), ssh.FingerprintSHA256(e.Key), strconv.Itoa(e.Line)}
}

// hostsMatching is the entries with text in them. A whole name finds the entry
// that is hashed, too.
func hostsMatching(entries []knownhosts.Entry, text string) []knownhosts.Entry {
	text = strings.ToLower(strings.TrimSpace(text))
	var out []knownhosts.Entry
	for _, e := range entries {
		if text == "" || e.Matches(text) || strings.Contains(strings.ToLower(strings.Join(append(hostsRow(e)[:3], e.Key.Type()), "\n")), text) {
			out = append(out, e)
		}
	}
	return out
}

// hostsStatus says what the list shows of total entries, or why nothing.
func hostsStatus(total, shown int) string {
	switch {
	case total == 0:
		return "Nothing in known_hosts yet: ssh adds a host when you first connect to it."
	case shown == 0:
		return "Nothing matches the filter."
	}
	return fmt.Sprintf("%s in known_hosts, %d shown.", plural(total, "key"), shown)
}

// hostsQuestion warns before an entry goes.
func hostsQuestion(e knownhosts.Entry) string {
	what := "the host on line " + strconv.Itoa(e.Line) + ", whose name is hashed"
	if !e.Hashed() {
		what = audit.Clean(e.Names())
	}
	text := "Remove " + what + " from known_hosts?\n\n" + hostKeyType(e.Key) + "\n" + ssh.FingerprintSHA256(e.Key) +
		"\n\nssh then asks about its key as for a host it has never seen. If the key changed and you do not know why, " +
		"somebody may be posing as the host: ask whoever runs it first.\n\nThe file as it is now is kept as known_hosts.old."
	if e.Marker == "revoked" {
		text += "\n\nThis entry marks a key as REVOKED. Without it, ssh takes that key again."
	}
	return text
}

// hostsTemplate is the Known hosts page's controls, hidden until its tab is
// chosen, in reading order.
func hostsTemplate(btn func(uint16, string) dlgItem, label func(uint16, uint32, string) dlgItem) []dlgItem {
	return []dlgItem{
		label(idHostsFilterLabel, 0, "Filter"),
		{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: idHostsFilter, class: classEdit},
		btn(idHostsRefresh, "Refresh"),
		{style: wsChild | wsTabStop | wsBorder | lvsReport | lvsSingleSel | lvsShowSelAlway | lvsNoSortHeader, id: idHostsList, className: classListView, text: "Known hosts"},
		label(idHostsCaption, 0, hostsCaption),
		btn(idHostsRemove, "Remove…"),
	}
}

// hostsLayout places the Known hosts page in body.
func hostsLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	k := &cardKit{out: out, m: m}
	bw := k.nat(idHostsRefresh, 90)
	out[idHostsRefresh] = box{body.x + body.w - bw, body.y, bw, btnH}
	lw := k.nat(idHostsFilterLabel, 44)
	out[idHostsFilterLabel] = box{body.x, body.y + (btnH-s(lyLabelH))/2, lw, s(lyLabelH)}
	ex := body.x + lw + gap
	out[idHostsFilter] = box{ex, body.y + (btnH-s(lyFieldH))/2, min(s(320), max(body.x+body.w-bw-gap-ex, 0)), s(lyFieldH)}
	footH := max(btnH, 2*s(lyLabelH))
	footY := body.y + body.h - footH
	rw := k.nat(idHostsRemove, 90)
	out[idHostsRemove] = box{body.x + body.w - rw, footY, rw, btnH}
	out[idHostsCaption] = box{body.x, footY, max(body.w-rw-gap, 0), footH}
	listY := body.y + btnH + gap
	out[idHostsList] = box{body.x, listY, body.w, max(footY-gap-listY, 0)}
}

// canGive reports whether the selected key can be used elsewhere: the agent has
// it.
func canGive(s MainState, sel *vaultops.IdentityView) bool {
	if sel == nil || !s.open() || sel.Fingerprint == "" || sel.Loaded != vaultops.LoadYes {
		return false
	}
	_, err := ssh.ParsePublicKey(sel.PublicKey)
	return err == nil
}

// parseHosts reads hosts as they are typed: between spaces or commas.
func parseHosts(text string) ([]string, error) {
	hosts := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r <= ' ' })
	return hosts, knownhosts.CheckPatterns(hosts)
}

// SetHosts offers the key fp to hosts, none for all, and works out what that
// makes of ssh's config.
func SetHosts(socketPath string, cfg config.Config, fp string, hosts []string) (sshconfig.Edit, error) {
	s, err := agent.Open(socketPath)
	if err != nil {
		return sshconfig.Edit{}, errors.New("the agent is not running")
	}
	defer s.Close()
	list, err := hostrules.All(s, cfg)
	if err != nil {
		return sshconfig.Edit{}, err
	}
	k, err := hostrules.Find(list, fp)
	if err != nil {
		return sshconfig.Edit{}, err
	}
	if err := hostrules.Set(s, cfg, k, hosts); err != nil {
		return sshconfig.Edit{}, err
	}
	var rules []sshconfig.Rule
	var keys []ssh.PublicKey
	for _, k := range list {
		if k.Fingerprint() == fp {
			k.Hosts = hosts
		}
		if len(k.Hosts) > 0 {
			rules = append(rules, sshconfig.Rule{Public: k.Public, Comment: k.Comment, Hosts: k.Hosts})
			keys = append(keys, k.Public)
		}
	}
	path, err := sshconfig.Path()
	if err != nil {
		return sshconfig.Edit{}, err
	}
	return sshconfig.Plan(path, func(text string) (string, error) { return sshconfig.SetRules(text, rules) }, keys...)
}

// diffQuestion shows a change to ssh's config and asks about it.
func diffQuestion(intro string, e sshconfig.Edit) string {
	ls := strings.Split(strings.TrimRight(e.Diff(), "\n"), "\n")
	if len(ls) > maxDiffLines {
		ls = append(ls[:maxDiffLines], "…")
	}
	return intro + "\n\n~/.ssh/config changes:\n\n" + strings.Join(ls, "\n") + "\n\nThe file as it is now is kept as config.bak."
}

// hostsLine says where a key is offered, for the details.
func hostsLine(h agent.KeyHosts) string {
	if len(h.Hosts) == 0 {
		return ""
	}
	line := "Offered to: " + strings.Join(h.Hosts, ", ")
	if h.FromConfig {
		line += " (config)"
	}
	return line
}

// formHost reads the ssh config form.
func formHost(alias, host, user, port, jump string, pub ssh.PublicKey, comment string) (sshconfig.Host, error) {
	h := sshconfig.Host{Alias: strings.TrimSpace(alias), HostName: strings.TrimSpace(host), User: strings.TrimSpace(user),
		Jump: strings.TrimSpace(jump), Public: pub, Comment: comment}
	if p := strings.TrimSpace(port); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return h, fmt.Errorf("%q is not a port", p)
		}
		h.Port = n
	}
	return h, h.Check()
}

// sshHostTemplate lays out the ssh config form.
func sshHostTemplate(name string) []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	items := []dlgItem{
		{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: 10, cx: 250, cy: 18, id: idMessage, class: classStatic,
			text: "Adds a host to ~/.ssh/config, so that 'ssh name' signs in to it with " + name + "."},
	}
	y := int16(32)
	for _, f := range []struct {
		label, edit uint16
		text        string
	}{
		{idFormAliasLabel, idFormAlias, "&Name:"}, {idFormHostLabel, idFormHost, "&Host or address:"}, {idFormUserLabel, idFormUser, "&User:"},
		{idFormPortLabel, idFormPort, "&Port:"}, {idFormJumpLabel, idFormJump, "Go &through:"},
	} {
		items = append(items,
			dlgItem{style: wsChild | wsVisible, x: 10, y: y + 2, cx: 70, cy: 10, id: f.label, class: classStatic, text: f.text},
			dlgItem{style: stop | esAutoHScroll, exStyle: wsExClientEdge, x: 84, y: y, cx: 176, cy: 14, id: f.edit, class: classEdit})
		y += 18
	}
	items = append(items,
		dlgItem{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: y + 2, cx: 250, cy: 10, id: idError, class: classStatic},
		dlgItem{style: stop | bsDefPush, x: 156, y: y + 16, cx: 50, cy: 14, id: idOK, class: classButton, text: "Next…"},
		dlgItem{style: stop, x: 210, y: y + 16, cx: 50, cy: 14, id: idCancel, class: classButton, text: "Cancel"})
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 270, y+38, "Add to ssh config", "Segoe UI", 9, items)
}
