package cli

import (
	"strings"
	"testing"
)

func TestWrapPhrase(t *testing.T) {
	phrase := "abandon ability able about above absent absorb abstract absurd abuse access accident"
	var got []string
	for _, line := range wrapPhrase([]byte(phrase), 30) {
		if len(line) > 30 {
			t.Errorf("line %q is longer than 30", line)
		}
		got = append(got, string(line))
	}
	if strings.Join(got, " ") != phrase {
		t.Errorf("lines %q do not make up the phrase", got)
	}
	if lines := wrapPhrase([]byte("averyveryverylongword short"), 5); len(lines) != 2 || string(lines[0]) != "averyveryverylongword" {
		t.Errorf("a word longer than a line: got %q", lines)
	}
	if lines := wrapPhrase(nil, 10); lines != nil {
		t.Errorf("nothing: got %q", lines)
	}
}
