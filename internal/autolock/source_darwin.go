package autolock

import (
	"context"
	"os/exec"
	"time"
)

// macOS announces a locked screen to programs with a Cocoa run loop, which
// this one has not, so ioreg is asked instead. Sleep is noticed on waking: see
// Watcher.tick.

// lockPollEvery is how often the screen is looked at.
const lockPollEvery = 5 * time.Second

type source struct{}

// NewSource watches this login session.
func NewSource() Source { return source{} }

func ioreg(args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func (source) Idle() time.Duration { return hidIdle(ioreg("-c", "IOHIDSystem", "-d", "4")) }

func (source) Watch(ctx context.Context, event func(Event)) error {
	tick := time.NewTicker(lockPollEvery)
	defer tick.Stop()
	was := false
	for {
		is := screenLocked(ioreg("-n", "Root", "-d1"))
		if is && !was {
			event(SessionLock)
		}
		was = is
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
