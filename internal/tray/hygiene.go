package tray

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// Looking after keys: the audit on the Keys page, reminders, a key's details,
// replacing it, and the profiles in the header. What they show is worked out
// here, so it is tested on every OS; hygiene_windows.go draws it.

// Item IDs, apart from the pages'.
const (
	idMainProfile = 1250 + iota
	idMainAudit
	idMenuTags
	idMenuNotes
	idMenuExpires
	idMenuRotate
	idMenuRotateFinish
)

// maxAuditLines keeps the audit's report to what fits on the screen.
const maxAuditLines = 14

// auditLabel is the audit button's: with how much there is to see to.
func auditLabel(found []hygiene.Finding) string {
	if n := hygiene.Count(found, hygiene.Bad) + hygiene.Count(found, hygiene.Warn); n > 0 {
		return fmt.Sprintf("Audit (%d)…", n)
	}
	return "Audit…"
}

// auditReport is what the audit found, as a message.
func auditReport(found []hygiene.Finding) string {
	if len(found) == 0 {
		return "The audit found nothing to see to."
	}
	marks := map[hygiene.Severity]string{hygiene.Bad: "✗", hygiene.Warn: "!", hygiene.Note: "–"}
	var b strings.Builder
	fmt.Fprintf(&b, "%d bad, %s worth a look, %s.\n", hygiene.Count(found, hygiene.Bad),
		plural(hygiene.Count(found, hygiene.Warn), "thing"), plural(hygiene.Count(found, hygiene.Note), "note"))
	for i, f := range found {
		if i == maxAuditLines {
			fmt.Fprintf(&b, "\nand %d more: run 'sshush audit'.", len(found)-i)
			break
		}
		b.WriteString("\n" + marks[f.Severity] + "  " + audit.Clean(f.Subject) + " " + audit.Clean(f.Detail) + ".")
	}
	b.WriteString("\n\nRight-click a key to replace it. 'sshush audit' says what else can be done.")
	return b.String()
}

// reminder says in a notification what has come due, once for each day.
type reminder struct{ said map[string]bool }

func (r *reminder) texts(found []hygiene.Finding, now time.Time) []string {
	var out []string
	for _, f := range found {
		text := ""
		switch f.ID {
		case "key.expired":
			text = audit.Clean(f.Subject) + " " + f.Detail + "."
		case "key.retire":
			text = audit.Clean(f.Subject) + " " + f.Detail + ". Open sshush to remove it."
		default:
			continue
		}
		said := now.Format(agent.DateFormat) + f.ID + f.Key
		if r.said[said] {
			continue
		}
		if r.said == nil {
			r.said = map[string]bool{}
		}
		r.said[said] = true
		out = append(out, text)
	}
	return out
}

// metaOf is what is kept of the selected key.
func metaOf(s MainState, sel *vaultops.IdentityView) agent.KeyMeta {
	if sel == nil {
		return agent.KeyMeta{}
	}
	if s.showsVault() {
		return sel.Meta
	}
	return hygiene.MetaOf(s.Meta, sel.Fingerprint)
}

// KeyWork says what can be done to look after the selected key.
type KeyWork struct {
	// Details are its tags, notes and reminder.
	Details bool
	// Rotate replaces it, and Finish removes it once it was replaced.
	Rotate, Finish bool
}

func keyWork(s MainState, sel *vaultops.IdentityView) KeyWork {
	if sel == nil || sel.Fingerprint == "" || !s.open() {
		return KeyWork{}
	}
	replaced := metaOf(s, sel).RetireOn != ""
	return KeyWork{
		Details: s.Meta != nil,
		Rotate:  s.isVault() && s.Meta != nil && !replaced,
		Finish:  s.isVault() && replaced,
	}
}

// rotateQuestion asks whether to replace id.
func rotateQuestion(id vaultops.IdentityView) string {
	typ, bits := vaultops.Replacement(vault.IdentityInfo{KeyType: id.KeyType, PublicKey: id.PublicKey})
	kind := strings.ToUpper(typ)
	if bits > 0 {
		kind = fmt.Sprintf("%s %d", kind, bits)
	}
	return "Replace " + identityName(id) + " with a new " + kind + " key?\n\n" +
		"The new key gets its hosts, policy, tags and constraints. The old one stays in the vault, and is let in wherever it is now, " +
		"until you remove it: you are reminded to in 30 days."
}

// parseTags reads tags as they are typed: between spaces or commas.
func parseTags(text string) []string {
	tags := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r <= ' ' })
	if tags == nil {
		return []string{}
	}
	return tags
}

// mergeQuestion asks whether to merge the conflict copies.
func mergeQuestion(paths []string) string {
	var names []string
	for _, p := range paths {
		names = append(names, filepath.Base(p))
	}
	return "Another PC changed the vault at the same time as this one, and its copy could not be synced:\n\n" + strings.Join(names, "\n") +
		"\n\nMerge it into the vault? Every key in either is kept, as it was changed last, less those that were removed. The copy is then renamed."
}

// profileLabel is how the header lists a profile.
func profileLabel(name string) string { return "Profile: " + name }

// profileQuestion asks whether to have the agent serve a profile.
func profileQuestion(name string) string {
	return "Serve the keys of the profile " + name + "?\n\nThe agent locks the vault it serves and restarts with this profile's."
}

// syncRows is what the Vault page says about the vault's folder.
func syncRows(s MainState) []VaultRow {
	var out []VaultRow
	if s.Synced != "" {
		out = append(out, VaultRow{"Synced by", s.Synced})
	}
	if n := len(s.Conflicts); n > 0 {
		out = append(out, VaultRow{"To merge", plural(n, "conflict copy") + conflictNames(s.Conflicts)})
	}
	return out
}

func conflictNames(paths []string) string {
	if len(paths) != 1 {
		return ""
	}
	return ": " + filepath.Base(utils.DisplayPath(paths[0]))
}

// probeProfiles fills in what s says of the config's profiles.
func (s *MainState) probeProfiles() {
	cfg, err := LoadConfig()
	if err != nil || !cfg.IsVault() {
		return
	}
	if names := cfg.ProfileNames(); len(names) > 1 {
		s.Profiles, s.Profile = names, cfg.ActiveProfile()
	}
}

// profileIndex is where the active profile is in the header's list.
func (s MainState) profileIndex() int { return slices.Index(s.Profiles, s.Profile) }
