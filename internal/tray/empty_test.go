package tray

import (
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
)

func TestHostsStatus(t *testing.T) {
	for _, tc := range []struct {
		total, shown int
		want         string
	}{
		{0, 0, "Nothing in known_hosts yet"},
		{5, 0, "Nothing matches the filter."},
		{5, 2, "5 keys in known_hosts, 2 shown."},
		{1, 1, "1 key in known_hosts, 1 shown."},
	} {
		if got := hostsStatus(tc.total, tc.shown); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%d of %d: %q, want %q", tc.shown, tc.total, got, tc.want)
		}
	}
}

// An empty list says so, unless something is wrong with it.
func TestEmptyListsSaySo(t *testing.T) {
	full := config.CoreSettings{KeyPaths: []string{"k"}, SearchDirs: []string{"d"}}
	for _, field := range []uint16{idSetKeysCaption, idSetDirsCaption} {
		if got := settingsCaptionFor(field, config.CoreSettings{}, nil); !strings.HasPrefix(got, "None") {
			t.Errorf("%d empty: %q", field, got)
		}
		if got := settingsCaptionFor(field, full, nil); got != settingsCaptions[field] {
			t.Errorf("%d with one: %q", field, got)
		}
		if got := settingsCaptionFor(field, config.CoreSettings{}, []FieldProblem{{field, "wrong", true}}); got != "wrong" {
			t.Errorf("%d with a problem: %q", field, got)
		}
	}
}
