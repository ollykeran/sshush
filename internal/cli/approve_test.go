package cli

import (
	"testing"
	"time"
)

func TestParseLifetime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"90": 90 * time.Second, "30m": 30 * time.Minute, "1h30m": 90 * time.Minute, "1W2d": 9 * 24 * time.Hour, "1m5": 65 * time.Second,
		"": 0, "0": 0, "h": 0, "1x": 0, "-1": 0, "1.5h": 0, "99999999999": 0, "9999999w": 0,
	} {
		got, err := parseLifetime(in)
		if got != want || (err != nil) != (want == 0) {
			t.Errorf("%q: %v, %v, want %v", in, got, err, want)
		}
	}
}
