package tray

import (
	"context"
	"errors"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/version"
	"github.com/ollykeran/sshush/internal/wslsetup"
)

// updateRelays gives each distro in probed whose relay is older than this
// sshush the relay that comes with it, and asks the distro again. tried keeps
// the distros that were tried while they run, so that one that fails is not
// tried again until it starts again. It reports whether any was updated.
func (t *tray) updateRelays(sys doctor.System, probed map[string]doctor.Distro, tried map[string]bool) bool {
	updated := false
	for name, d := range probed {
		if tried[name] || !relayBehind(d) {
			continue
		}
		tried[name] = true
		err := updateRelay(sys, name)
		if err != nil && !errors.Is(err, errRelayAsk) {
			showToast(relayFailedText(name, oneLine(err.Error())))
		}
		if err != nil || !relayUpdated(sys, probed, name) {
			continue
		}
		showToast(relayUpdatedText(name))
		updated = true
	}
	return updated
}

// errRelayAsk is updateRelay's when the user is to decide.
var errRelayAsk = errors.New("the startup file would change")

// updateRelay updates the relay in the distro name, unless that would change
// its startup file: then the user is told, once for each version.
func updateRelay(sys doctor.System, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	c, err := wslsetup.Plan(ctx, sys, name, wslsetup.Options{})
	if err != nil {
		return err
	}
	if c.Diff() != "" {
		told := decodeRelayTold(loadSetting(relayUpdateValue))
		if told[name] != version.Version {
			told[name] = version.Version
			saveSetting(relayUpdateValue, told.encode())
			showToast(relayAskText(name))
		}
		return errRelayAsk
	}
	return c.Apply(ctx, sys)
}

// relayUpdated asks the distro name again, after its relay was updated, and
// reports whether it is.
func relayUpdated(sys doctor.System, probed map[string]doctor.Distro, name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
	defer cancel()
	d := doctor.Distros(ctx, sys, []string{name})[0]
	if d.Err != nil {
		delete(probed, name) // asked again next time
		return true
	}
	probed[name] = d
	return !relayBehind(d)
}
