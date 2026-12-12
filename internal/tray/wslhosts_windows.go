package tray

import (
	"context"
	"slices"
	"time"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/version"
)

// The hosts in WSL distros' ssh configs are read only from distros that run:
// asking one that does not would start it. What a distro had is kept while it
// is stopped, and in the registry for the next time the tray starts.

const (
	wslHostsEvery = time.Minute
	wslHostsValue = "ConnectWSL" // the registry value they are kept in
)

// askWSLHosts has the distros' hosts read again soon.
func (t *tray) askWSLHosts() {
	select {
	case t.wslAsks <- struct{}{}:
	default: // it will be
	}
}

// reaskWSLHosts is askWSLHosts, also asking again how sshush stands in each
// distro, which may have been set up since.
func (t *tray) reaskWSLHosts() {
	t.wslReprobe.Store(true)
	t.askWSLHosts()
}

// watchWSLHosts keeps t.wslHosts up to date for as long as the tray runs, and
// has each distro's relay brought up to this version as the distro is first
// seen running.
func (t *tray) watchWSLHosts() {
	last := decodeWSLHosts(loadSetting(wslHostsValue))
	t.wslHosts.Store(&last)
	probed := map[string]doctor.Distro{} // of the distros that ran when last looked
	tried := map[string]bool{}           // relays updated, or tried, since the distro started
	tick := time.NewTicker(wslHostsEvery)
	for {
		if t.wslReprobe.Swap(false) {
			clear(probed)
		}
		hosts := t.trayConfig().WSL
		if hosts || version.Version != "dev" {
			ctx, cancel := context.WithTimeout(context.Background(), distroTimeout)
			sys := doctor.Local(runtime.ConfigPathDefault())
			installed, running := probeDistros(ctx, sys, probed)
			cancel()
			for name := range tried {
				if !slices.Contains(running, name) {
					delete(tried, name)
				}
			}
			if t.updateRelays(sys, probed, tried) {
				t.connectChanged()
			}
			if next := wslHostsOf(probed, installed, running, last); hosts && !slices.EqualFunc(next, last, wslSourceEqual) {
				last = next
				t.wslHosts.Store(&next)
				saveSetting(wslHostsValue, encodeWSLHosts(next))
				t.connectChanged()
			}
		}
		select {
		case <-tick.C:
		case <-t.wslAsks:
		}
	}
}

func wslSourceEqual(a, b wslSource) bool {
	return a.Distro == b.Distro && a.Socket == b.Socket && a.Relay == b.Relay && a.Stale == b.Stale && slices.Equal(a.Hosts, b.Hosts)
}

// probeDistros asks the distros that run how sshush stands there, each once
// each time it starts; probed keeps the answers, of those that run.
func probeDistros(ctx context.Context, sys doctor.System, probed map[string]doctor.Distro) (installed, running []string) {
	installed = userDistros()
	if len(installed) == 0 {
		clear(probed)
		return nil, nil
	}
	running = doctor.Running(ctx, sys)
	for name := range probed {
		if !slices.Contains(running, name) {
			delete(probed, name) // to be asked again once it starts
		}
	}
	var ask []string
	for _, name := range running {
		if _, ok := probed[name]; !ok && slices.Contains(installed, name) {
			ask = append(ask, name)
		}
	}
	for _, d := range doctor.Distros(ctx, sys, ask) {
		if d.Err == nil {
			probed[d.Name] = d
		}
	}
	return installed, running
}

// wslHostsOf reads the hosts of the distros that run and are set up with
// sshush.
func wslHostsOf(probed map[string]doctor.Distro, installed, running []string, last []wslSource) []wslSource {
	read := map[string]wslSource{}
	for name, d := range probed {
		if !d.Ready() || d.Home == "" || d.Socket == "" || d.SSHConfig == "" || !distroName.MatchString(name) {
			continue
		}
		// Where ~/.ssh/config is a link, Windows cannot follow it: the
		// distro said where it leads.
		root := `\\wsl.localhost\` + name
		config := root + toWindowsPath(d.SSHConfig)
		hosts, _ := sshconfig.AliasesIn(config, sshconfig.PathMap{Root: root, Home: d.Home})
		if len(hosts) > 0 {
			read[name] = wslSource{Distro: name, Hosts: hosts, Socket: d.Socket, Relay: d.UsesRelay()}
		}
	}
	return nextWSLHosts(installed, read, last, running)
}

// toWindowsPath is a path of a distro's, as Windows sees it under the distro's
// root.
func toWindowsPath(linux string) string {
	b := []byte(linux)
	for i := range b {
		if b[i] == '/' {
			b[i] = '\\'
		}
	}
	return string(b)
}
