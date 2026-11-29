package tray

import (
	"bytes"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/doctor"
)

// templateIDs reads a dialog's items, checking what every template must hold.
func templateIDs(t *testing.T, b []uint16) map[uint16]string {
	t.Helper()
	_, offsets, ids, _, texts := readTemplate(t, b)
	seen := map[uint16]string{}
	for i, id := range ids {
		if _, twice := seen[id]; twice {
			t.Errorf("id %d used twice", id)
		}
		if offsets[i]%2 != 0 {
			t.Errorf("item %d is not on a DWORD boundary", i)
		}
		seen[id] = texts[i]
	}
	return seen
}

func TestDoctorTemplate(t *testing.T) {
	ids := templateIDs(t, doctorTemplate())
	for _, id := range []uint16{idDoctorList, idDoctorDetail, idDoctorFix, idDoctorAgain, idMessage, idCancel} {
		if _, ok := ids[id]; !ok {
			t.Errorf("no control %d", id)
		}
	}
}

func TestDoctorText(t *testing.T) {
	r := doctor.Report{
		{ID: "a", Title: "Service", Result: doctor.Result{Status: doctor.Fail, Detail: "it is running", Fix: &doctor.Fix{Describe: "Stop it", NeedsAdmin: true}}},
		{ID: "b", Title: "Fine", Result: doctor.Result{Status: doctor.OK}},
	}
	if rows := doctorRows(r); len(rows) != 2 || !strings.HasPrefix(rows[0], "✗") {
		t.Errorf("rows: %q", rows)
	}
	if d := doctorDetail(r[0]); !strings.Contains(d, "It is running.") || !strings.Contains(d, "administrator") {
		t.Errorf("detail: %q", d)
	}
	if s := doctorSummary(r[1:]); !strings.Contains(s, "Nothing") {
		t.Errorf("summary of nothing wrong: %q", s)
	}
	if problemTooltip("x", problems{}) != "x" || !strings.Contains(problemTooltip("x", problems{doctor: 1}), "1 problem") || !strings.Contains(problemTooltip("x", problems{audit: 2}), "audit found 2 problems") {
		t.Error("tooltip")
	}
}

func TestBadged(t *testing.T) {
	for _, name := range []string{"unreachable", "keys", "locked", "unlocked"} {
		ico, err := os.ReadFile("icons/" + name + ".ico")
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(ico)
		got, err := badged(ico)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ico, before) {
			t.Error("the icon itself was changed")
		}
		for _, size := range []int{16, 32, 48} {
			data, w, err := icoImage(got, size)
			if err != nil || w != size {
				t.Fatalf("%s at %d: width %d, %v", name, size, w, err)
			}
			img, err := png.Decode(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if c := img.At(size-size/4, size-size/4); c != badgeColor {
				t.Errorf("%s at %d: no dot, %v", name, size, c)
			}
		}
	}
	if _, err := badged([]byte("not an icon")); err == nil {
		t.Error("took what is not an icon")
	}
}

// Every control of the wizard is on one page or on all, and every page's is in
// the template.
func TestWizardTemplate(t *testing.T) {
	ids := templateIDs(t, wizardTemplate())
	onPage := map[uint16]bool{idWizTitle: true, idWizBody: true, idWizStatus: true, idWizBack: true, idWizNext: true, idCancel: true}
	for i, p := range wizardPages {
		if p.title == "" || p.body == "" {
			t.Errorf("page %d says nothing", i)
		}
		for _, id := range p.controls {
			if onPage[id] {
				t.Errorf("control %d is on two pages", id)
			}
			onPage[id] = true
			if _, ok := ids[id]; !ok {
				t.Errorf("control %d is not in the template", id)
			}
		}
	}
	for id := range ids {
		if !onPage[id] {
			t.Errorf("control %d is on no page", id)
		}
	}
}

func TestSourcesOf(t *testing.T) {
	for _, tc := range []struct {
		facts wizardFacts
		want  wizardSources
	}{
		{wizardFacts{}, wizardSources{}},
		{wizardFacts{Git: true}, wizardSources{GitBash: true}},
		{wizardFacts{Git: true, ServiceKeys: true}, wizardSources{Service: true}},
		{wizardFacts{PuTTYKeys: true, OnePassword: true}, wizardSources{Pageant: true, OnePassword: true}},
		{wizardFacts{KeePassXC: true, ServiceInUse: true}, wizardSources{KeePassXC: true, Service: true}},
	} {
		if got := sourcesOf(tc.facts); got != tc.want {
			t.Errorf("%+v: got %+v", tc.facts, got)
		}
	}
	if n := keysNote(wizardSources{OnePassword: true}, true); !strings.Contains(n, "export") {
		t.Errorf("1Password: %q", n)
	}
}

func TestWizardOffers(t *testing.T) {
	fix := doctor.Result{Fix: &doctor.Fix{}}
	got := wizardOffers(doctor.Report{{ID: "git.ssh", Result: fix}, {ID: "win.pageant-owner"}})
	if !got[idWizGitSSH] || got[idWizTakePageant] || got[idWizStopService] {
		t.Errorf("got %v", got)
	}
}
