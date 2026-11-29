// Package hygiene looks for keys that should be replaced, protected or removed:
// weak ones, old ones, ones nobody uses, files anybody can read. It only looks;
// 'sshush rotate' is what can be done about most of it.
package hygiene

import (
	"cmp"
	"crypto/rsa"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
)

// Severity is how much a finding matters.
type Severity string

// The severities.
const (
	Bad  Severity = "bad"
	Warn Severity = "warn"
	Note Severity = "note"
)

func (s Severity) rank() int { return slices.Index([]Severity{Bad, Warn, Note}, s) }

// Finding is something to look at.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	// Subject is the key, or the file, as the user knows it, and Key the key's
	// fingerprint.
	Subject string `json:"subject"`
	Key     string `json:"key,omitempty"`
	Detail  string `json:"detail"`
	// Fix says what can be done, as an instruction.
	Fix string `json:"fix,omitempty"`
}

// Key is a key to look at.
type Key struct {
	Fingerprint, Comment string
	Type                 string // for one that does not parse
	Public               ssh.PublicKey
	Meta                 agent.KeyMeta
	// Vault reports that the key is in the agent's vault.
	Vault bool
}

// File is a private key file.
type File struct {
	Path, Fingerprint string
	// Comment is the one in the file, "" for none.
	Comment   string
	Public    ssh.PublicKey
	Encrypted bool
	// Private reports that only its owner can read it. Unknown says that this
	// could not be told.
	Private, Unknown bool
	Modified         time.Time
}

// Input is what to look at.
type Input struct {
	Keys  []Key
	Files []File
	// Profiles is the fingerprints in each profile's vault.
	Profiles map[string][]string
	// Conflicts are conflict copies of the vault that can be merged into it,
	// and Others those under another passphrase.
	Conflicts, Others []string
	// Synced names what syncs the vault's folder, "" for nothing.
	Synced string
}

// Limits say when a key is stale or old. Zero is never.
type Limits struct {
	Stale  time.Duration // since it was used
	MaxAge time.Duration // since it was added
}

// Day and Year are lengths of time limits are given in.
const (
	Day  = 24 * time.Hour
	Year = 365 * Day
)

// DefaultLimits are 180 days and 3 years.
var DefaultLimits = Limits{Stale: 180 * Day, MaxAge: 3 * Year}

// sha1Window is how long ago a SHA-1 signature may be to be mentioned.
const sha1Window = 90 * Day

// Count is how many of fs have severity s.
func Count(fs []Finding, s Severity) int {
	n := 0
	for _, f := range fs {
		if f.Severity == s {
			n++
		}
	}
	return n
}

// Check looks at in, and returns what it finds, the worst first.
func Check(in Input, l Limits, now time.Time) []Finding {
	var out []Finding
	inAgent := map[string]bool{}
	for _, k := range in.Keys {
		inAgent[k.Fingerprint] = true
		out = append(out, checkKey(k, l, now)...)
	}
	seen := map[string]bool{}
	for _, f := range in.Files {
		out = append(out, checkFile(f)...)
		if f.Public != nil && !inAgent[f.Fingerprint] && !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			k := Key{Fingerprint: f.Fingerprint, Comment: cmp.Or(f.Comment, f.Path), Public: f.Public}
			k.Meta.AddedAt = f.Modified
			out = append(out, checkKey(k, l, now)...)
		}
	}
	out = append(out, duplicates(in)...)
	out = append(out, shared(in)...)
	for _, path := range in.Conflicts {
		out = append(out, Finding{ID: "vault.conflict", Severity: Warn, Subject: path,
			Detail: "another PC's copy of the vault, which could not be synced",
			Fix:    "merge it into the vault with 'sshush vault merge'"})
	}
	for _, path := range in.Others {
		out = append(out, Finding{ID: "vault.conflict", Severity: Note, Subject: path,
			Detail: "a copy of a vault under another passphrase, which cannot be merged",
			Fix:    "delete it once you are sure the vault has all you need"})
	}
	if in.Synced != "" {
		out = append(out, Finding{ID: "vault.synced", Severity: Note, Subject: "vault",
			Detail: "its folder is synced by " + in.Synced + ": changes made on several PCs are merged, as long as each has this version of sshush or later"})
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(a.Severity.rank()-b.Severity.rank(), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Subject, b.Subject))
	})
	return out
}

func name(k Key) string { return cmp.Or(k.Comment, k.Fingerprint) }

func checkKey(k Key, l Limits, now time.Time) []Finding {
	var out []Finding
	add := func(id string, s Severity, detail, fix string) {
		out = append(out, Finding{ID: id, Severity: s, Subject: name(k), Key: k.Fingerprint, Detail: detail, Fix: fix})
	}
	rotate := "replace it"
	if k.Vault {
		rotate = "replace it with 'sshush rotate " + k.Fingerprint + "'"
	}
	if k.Meta.RetireOn != "" {
		// It is being replaced, which is all that could be said of it.
		if Due(k.Meta.RetireOn, now) {
			add("key.retire", Warn, "was replaced, and was to be removed on "+k.Meta.RetireOn,
				"remove it with 'sshush rotate --finish "+k.Fingerprint+"'")
		}
		return out
	}
	typ := k.Type
	if k.Public != nil {
		typ = k.Public.Type()
	}
	switch typ {
	case "ssh-dss":
		add("key.dsa", Bad, "is a DSA key, which OpenSSH no longer takes", rotate)
	case ssh.KeyAlgoRSA:
		switch n := rsaBits(k.Public); {
		case n == 0:
		case n < 2048:
			add("key.rsa-short", Bad, fmt.Sprintf("is an RSA key of %d bits, which is too few", n), rotate)
		case n < 3072:
			add("key.rsa-short", Warn, fmt.Sprintf("is an RSA key of %d bits; 3072 or more is advised", n), rotate)
		}
		if t := k.Meta.LastSHA1; !t.IsZero() && now.Sub(t) < sha1Window {
			add("key.sha1", Warn, "signed with SHA-1 (ssh-rsa) on "+t.Local().Format(agent.DateFormat)+": the server or the program that asked is old",
				"update the server or the program")
		}
	case ssh.KeyAlgoECDSA256:
		if k.Meta.Hardware == nil { // a TPM, or a card, has no Ed25519
			add("key.ecdsa-p256", Note, "is an ECDSA P-256 key; Ed25519 is the better choice for a new one", "")
		}
	}
	if Due(k.Meta.ExpiresOn, now) {
		add("key.expired", Warn, "was to be replaced by "+k.Meta.ExpiresOn, rotate)
	}
	if t := k.Meta.AddedAt; l.MaxAge > 0 && !t.IsZero() && now.Sub(t) > l.MaxAge {
		add("key.old", Warn, "is "+Ago(t, now)+" old", rotate)
	}
	// Nothing is known of before use was recorded, or the key was there.
	if since := k.Meta.UseSince; l.Stale > 0 && !since.IsZero() {
		last := since
		for _, t := range []time.Time{k.Meta.AddedAt, k.Meta.LastUsed} {
			if t.After(last) {
				last = t
			}
		}
		if now.Sub(last) > l.Stale {
			add("key.stale", Warn, "has not been used for "+Ago(last, now), "remove it if nothing needs it")
		}
	}
	return out
}

func rsaBits(pub ssh.PublicKey) int {
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
			return k.N.BitLen()
		}
	}
	return 0
}

func checkFile(f File) []Finding {
	var out []Finding
	if !f.Encrypted {
		out = append(out, Finding{ID: "file.plain", Severity: Warn, Subject: f.Path, Key: f.Fingerprint,
			Detail: "is a private key file with no passphrase",
			Fix:    "keep the key in the vault alone, or give the file a passphrase with 'ssh-keygen -p -f FILE'"})
	}
	if !f.Private && !f.Unknown {
		out = append(out, Finding{ID: "file.readable", Severity: Bad, Subject: f.Path, Key: f.Fingerprint,
			Detail: "is a private key file that others can read",
			Fix:    "let only yourself read it"})
	}
	return out
}

// duplicates finds keys that go by several comments.
func duplicates(in Input) []Finding {
	comments := map[string][]string{}
	note := func(fp, comment string) {
		if fp != "" && comment != "" && !slices.Contains(comments[fp], comment) {
			comments[fp] = append(comments[fp], comment)
		}
	}
	for _, k := range in.Keys {
		note(k.Fingerprint, k.Comment)
	}
	for _, f := range in.Files {
		note(f.Fingerprint, f.Comment)
	}
	var out []Finding
	for fp, cs := range comments {
		if len(cs) > 1 {
			out = append(out, Finding{ID: "key.duplicate", Severity: Note, Subject: cs[0], Key: fp,
				Detail: "is the same key as " + strings.Join(cs[1:], ", ")})
		}
	}
	return out
}

// shared finds keys that are in several profiles' vaults.
func shared(in Input) []Finding {
	where := map[string][]string{}
	for profile, fps := range in.Profiles {
		for _, fp := range fps {
			where[fp] = append(where[fp], profile)
		}
	}
	var out []Finding
	for fp, profiles := range where {
		if len(profiles) < 2 {
			continue
		}
		subject := fp
		for _, k := range in.Keys {
			if k.Fingerprint == fp {
				subject = name(k)
			}
		}
		slices.Sort(profiles)
		out = append(out, Finding{ID: "key.profiles", Severity: Warn, Subject: subject, Key: fp,
			Detail: "is in several profiles: " + strings.Join(profiles, ", "),
			Fix:    "have a key for each profile, so that one does not give the other away"})
	}
	return out
}

// Due reports whether date, as [agent.DateFormat] writes it, has come.
func Due(date string, now time.Time) bool {
	t, err := time.ParseInLocation(agent.DateFormat, date, now.Location())
	return err == nil && !now.Before(t)
}

// Ago is how long ago t was, roughly.
func Ago(t, now time.Time) string {
	n, unit := 0, ""
	switch d := now.Sub(t); {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		n, unit = int(d/time.Minute), "minute"
	case d < Day:
		n, unit = int(d/time.Hour), "hour"
	case d < 60*Day:
		n, unit = int(d/Day), "day"
	case d < 2*Year:
		n, unit = int(d/(30*Day)), "month"
	default:
		n, unit = int(d/Year), "year"
	}
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// MetaLines describes a key's details, a line for each thing.
func MetaLines(m agent.KeyMeta, now time.Time) []string {
	var out []string
	switch {
	case !m.LastUsed.IsZero():
		out = append(out, "Last used: "+Ago(m.LastUsed, now)+" ago ("+m.LastUsed.Local().Format("2006-01-02 15:04")+")")
	case !m.UseSince.IsZero():
		out = append(out, "Last used: not since "+later(m.UseSince, m.AddedAt).Local().Format(agent.DateFormat))
	}
	if !m.AddedAt.IsZero() {
		out = append(out, "Age: "+Ago(m.AddedAt, now)+" (added "+m.AddedAt.Local().Format(agent.DateFormat)+")")
	}
	if m.Hardware != nil {
		out = append(out, "Hardware: "+m.Hardware.String())
	}
	if len(m.Tags) > 0 {
		out = append(out, "Tags: "+strings.Join(m.Tags, ", "))
	}
	if m.Notes != "" {
		out = append(out, "Notes: "+strings.Join(strings.Fields(m.Notes), " "))
	}
	if m.Notify {
		out = append(out, "Notify: when used")
	}
	if m.ExpiresOn != "" {
		out = append(out, "Replace by: "+m.ExpiresOn)
	}
	if m.RetireOn != "" {
		line := "Retiring: to be removed on " + m.RetireOn
		if m.ReplacedBy != "" {
			line += ", replaced by " + m.ReplacedBy
		}
		out = append(out, line)
	}
	return out
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
