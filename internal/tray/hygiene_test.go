package tray

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/vaultops"
)

func TestAuditReport(t *testing.T) {
	if got := auditLabel(nil); got != "Audit…" {
		t.Error(got)
	}
	var found []hygiene.Finding
	for range maxAuditLines + 3 {
		found = append(found, hygiene.Finding{Severity: hygiene.Warn, Subject: "k\x1b[2J", Detail: "is old"})
	}
	found = append(found, hygiene.Finding{Severity: hygiene.Note, Subject: "n", Detail: "d"})
	if got := auditLabel(found); got != "Audit (17)…" {
		t.Error(got)
	}
	text := auditReport(found)
	if !strings.Contains(text, "and 4 more") || strings.Contains(text, "\x1b") || strings.Count(text, "is old") != maxAuditLines {
		t.Error(text)
	}
	if got := auditReport(nil); !strings.Contains(got, "nothing") {
		t.Error(got)
	}
}

func TestReminder(t *testing.T) {
	found := []hygiene.Finding{{ID: "key.expired", Key: "a", Subject: "A", Detail: "x"}, {ID: "key.retire", Key: "b", Subject: "B", Detail: "y"}, {ID: "key.old", Key: "c"}}
	var r reminder
	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.Local)
	if got := r.texts(found, now); len(got) != 2 {
		t.Errorf("said %q", got)
	}
	if got := r.texts(found, now.Add(time.Hour)); len(got) != 0 {
		t.Errorf("said again %q", got)
	}
	if got := r.texts(found, now.AddDate(0, 0, 1)); len(got) != 2 {
		t.Errorf("the next day said %q", got)
	}
}

func TestKeyWork(t *testing.T) {
	sel := &vaultops.IdentityView{Fingerprint: "SHA256:a"}
	s := MainState{Reachable: true, Backend: agent.Backend{Mode: "vault", SpeaksOps: true}, Listing: true,
		Listed: vaultops.ListResult{Initialized: true}, Meta: map[string]agent.KeyMeta{}}
	if got := keyWork(s, sel); got != (KeyWork{Details: true, Rotate: true}) {
		t.Errorf("got %+v", got)
	}
	replaced := *sel
	replaced.Meta.RetireOn = "2026-12-01"
	if got := keyWork(s, &replaced); got != (KeyWork{Details: true, Finish: true}) {
		t.Errorf("replaced: %+v", got)
	}
	locked := s
	locked.Backend.VaultLocked = true
	older := s
	older.Meta = nil
	if keyWork(locked, sel) != (KeyWork{}) || keyWork(older, sel) != (KeyWork{}) || keyWork(s, nil) != (KeyWork{}) {
		t.Error("something can be done that cannot")
	}
	keys := MainState{Reachable: true, Backend: agent.Backend{Mode: "keys", SpeaksOps: true}, Meta: map[string]agent.KeyMeta{"SHA256:a": {Notes: "n"}}}
	if got := keyWork(keys, sel); got != (KeyWork{Details: true}) || metaOf(keys, sel).Notes != "n" {
		t.Errorf("key files: %+v", got)
	}
	if q := rotateQuestion(*sel); !strings.Contains(q, "ED25519") {
		t.Error(q)
	}
}

func TestDetailOf_meta(t *testing.T) {
	s := MainState{Reachable: true, Backend: agent.Backend{Mode: "vault"}, Listing: true, Listed: vaultops.ListResult{Initialized: true}}
	sel := &vaultops.IdentityView{Fingerprint: "SHA256:a", Meta: agent.KeyMeta{Tags: []string{"corp"}, ExpiresOn: "2027-01-01", Notify: true, AddedAt: time.Now()}}
	text := strings.Join(detailOf(s, sel).Certificate, "\n")
	if !strings.Contains(text, "Age:") {
		t.Errorf("no age in %q", text)
	}
	for _, not := range []string{"Tags:", "Replace by:", "Notify"} { // the Details view has them
		if strings.Contains(text, not) {
			t.Errorf("%q is in %q", not, text)
		}
	}
	sel.Meta.RetireOn = "2027-02-01"
	if d := detailOf(s, sel); !strings.HasPrefix(d.Sub, "to be removed on 2027-02-01") {
		t.Errorf("says %q", d.Sub)
	}
}

func TestSyncRows(t *testing.T) {
	if got := syncRows(MainState{}); len(got) != 0 {
		t.Errorf("got %v", got)
	}
	s := MainState{Synced: "OneDrive", Conflicts: []string{filepath.Join("x", "vault-PC.json")}}
	if got := syncRows(s); len(got) != 2 || !strings.Contains(got[1].Value, "vault-PC.json") {
		t.Errorf("got %v", got)
	}
	if q := mergeQuestion(s.Conflicts); !strings.Contains(q, "vault-PC.json") {
		t.Error(q)
	}
}

func TestProfileIndex(t *testing.T) {
	s := MainState{Profiles: []string{"default", "work"}, Profile: "work"}
	if s.profileIndex() != 1 || (MainState{}).profileIndex() != -1 {
		t.Error("the wrong profile is shown")
	}
	if !slices.Equal(parseTags(" a, b;c "), []string{"a", "b", "c"}) || parseTags("") == nil {
		t.Error("tags are not parsed")
	}
}
