package autolock

import (
	"regexp"
	"strconv"
	"time"
)

// What macOS's ioreg prints, read here so that it is tested on every OS.

var (
	reLocked = regexp.MustCompile(`"CGSSessionScreenIsLocked"\s*=\s*Yes`)
	reIdle   = regexp.MustCompile(`"HIDIdleTime"\s*=\s*(\d+)`)
)

// screenLocked reports whether the console session's screen is locked, from
// ioreg's root entry.
func screenLocked(out string) bool { return reLocked.MatchString(out) }

// hidIdle is the time since the last input, from ioreg's HID system entry.
func hidIdle(out string) time.Duration {
	m := reIdle.FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	ns, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0
	}
	return time.Duration(ns)
}
