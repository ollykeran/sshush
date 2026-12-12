package tray

import (
	"errors"
	"strings"
	"testing"
)

const testPhrase = "one two three four five six seven eight nine ten eleven twelve " +
	"thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty alpha bravo charlie delta"

func openPhrase(t *testing.T) (*uiThread, *testDialog) {
	t.Helper()
	u := onDesktop(t, func() { showRecoveryPhrase(0, "Keep it safe.", []byte(testPhrase)) })
	return u, u.dialog()
}

func TestPhraseShown(t *testing.T) {
	u, d := openPhrase(t)
	if got := d.text(idMessage); got != "Keep it safe." {
		t.Errorf("message %q", got)
	}
	shown := strings.Fields(d.text(idEdit))
	for i, w := range strings.Fields(testPhrase) {
		if 2*i+1 >= len(shown) || shown[2*i] != itoa(i+1)+"." || shown[2*i+1] != w {
			t.Fatalf("word %d is not %q: %q", i+1, w, shown)
		}
	}
	d.click(idOK)
	u.wait()
	if phraseDialog.phrase != nil {
		t.Error("the phrase is kept")
	}
}

func TestPhraseClosesOnlyOnceSaved(t *testing.T) {
	u, d := openPhrase(t)
	d.escape()
	d.stays()
	d.close()
	d.stays()
	d.click(idOK)
	u.wait()
}

func TestPhraseCopy(t *testing.T) {
	copied := ""
	stub(t, &osCopySecret, func(s string) error { copied = s; return nil })
	u, d := openPhrase(t)
	d.click(idExtra)
	d.stays()
	if copied != testPhrase || d.text(idExtra) != "Copied" {
		t.Errorf("copied %q, the button says %q", copied, d.text(idExtra))
	}
	d.click(idOK)
	u.wait()
}

func TestPhraseCopyFails(t *testing.T) {
	stub(t, &osCopySecret, func(string) error { return errors.New("clipboard is busy") })
	said := ""
	stub(t, &osMessageBox, func(_ uintptr, text string, _ uint32) int { said = text; return idOK })
	u, d := openPhrase(t)
	d.click(idExtra)
	d.stays()
	if !strings.Contains(said, "clipboard is busy") || strings.Contains(said, "three") || d.text(idExtra) != "&Copy" {
		t.Errorf("said %q, the button says %q", said, d.text(idExtra))
	}
	d.click(idOK)
	u.wait()
}
