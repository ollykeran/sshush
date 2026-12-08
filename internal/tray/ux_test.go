package tray

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/mobaxterm"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/vaultops"
)

func TestWatchReducer(t *testing.T) {
	now := time.Now()
	soon := now.Add(10*time.Minute + time.Second)
	var r watchReducer
	if w := r.work(agent.WatchPage{Resync: true}, now, true); !w.Refresh || !w.Activity || !w.Approvals || len(w.Toasts) != 0 {
		t.Errorf("resync: %+v", w)
	}
	if w := r.work(agent.WatchPage{}, now, true); !reflect.DeepEqual(w, watchWork{}) {
		t.Errorf("nothing happened: %+v", w)
	}
	page := func(e agent.WatchEvent) agent.WatchPage { return agent.WatchPage{Events: []agent.WatchEvent{e}} }
	if w := r.work(page(agent.WatchEvent{Kind: agent.WatchActivity}), now, true); w.Refresh || !w.Activity || w.Approvals {
		t.Errorf("activity: %+v", w)
	}
	pass := page(agent.WatchEvent{Kind: agent.WatchPassphrase, KeyFP: "SHA256:a", KeyComment: "evil\x1b[2J"})
	if w := r.work(pass, now, true); len(w.Toasts) != 1 || !w.Refresh || strings.Contains(w.Toasts[0], "\x1b") {
		t.Errorf("passphrase: %+v", w)
	}
	if w := r.work(pass, now.Add(time.Second), true); len(w.Toasts) != 0 {
		t.Errorf("said again at once: %+v", w)
	}
	cert := page(agent.WatchEvent{Kind: agent.WatchCertExpiring, KeyFP: "SHA256:a", Expires: &soon})
	if w := r.work(cert, now, true); len(w.Toasts) != 1 || !strings.Contains(w.Toasts[0], "10m") {
		t.Errorf("certificate: %+v", w)
	}
	if w := r.work(cert, now, false); len(w.Toasts) != 0 {
		t.Errorf("certificate nobody wants to hear of: %+v", w)
	}
}

func TestPollEvery(t *testing.T) {
	if pollEvery(true, 0) != pollWatched || pollEvery(false, 0) != pollActive || pollEvery(false, time.Hour) != pollIdle {
		t.Error("wrong intervals")
	}
}

func TestHotkeyCode(t *testing.T) {
	for _, tc := range []struct {
		in       string
		mods, vk uint32
		ok       bool
	}{
		{"win+alt+l", modWin | modAlt, 'L', true},
		{"Ctrl + Shift + 7", modCtrl | modShift, '7', true},
		{"win+f11", modWin, 0x7A, true},
		{"win+l", 0, 0, false},
		{"l", 0, 0, false},
		{"alt+f4", 0, 0, false},
		{"win+win+l", 0, 0, false},
		{"ctrl+alt+f12", 0, 0, false},
		{"ctrl+alt+", 0, 0, false},
		{"", 0, 0, false},
	} {
		mods, vk, err := hotkeyCode(tc.in)
		if (err == nil) != tc.ok || mods != tc.mods || vk != tc.vk {
			t.Errorf("%q: %x %x %v", tc.in, mods, vk, err)
		}
	}
	for _, c := range append(slices.Clone(lockHotkeys), unlockHotkeys...) {
		if _, _, err := hotkeyCode(c); c != "" && err != nil {
			t.Errorf("the choice %q: %v", c, err)
		}
	}
	if got := hotkeyLabel("win+alt+l"); got != "Win+Alt+L" {
		t.Errorf("label %q", got)
	}
	if got := hotkeyChoices(lockHotkeys, "ctrl+alt+9"); got[len(got)-1] != "ctrl+alt+9" || len(lockHotkeys) != 4 {
		t.Errorf("choices %q", got)
	}
}

func TestConnectionsOf(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	moba := []mobaxterm.Session{{Name: "nas", Folder: "Lab", Host: "10.0.0.9", User: "root", Port: "2222"}}
	src := connectSources{
		Windows: []sshconfig.Alias{{Name: "web", HostName: "web.example.com"}, {Name: "Bastion", HostName: "10.0.0.1"}, {Name: "git", HostName: "github.com"}},
		WSL:     []wslSource{{Distro: "Ubuntu", Hosts: []sshconfig.Alias{{Name: "git", HostName: "github.com"}, {Name: "box", HostName: "box"}}, Socket: "/s", Relay: true, Stale: true}},
		PuTTY:   []string{"b", "a"},
		Moba:    moba,
	}
	recent := []recentHost{
		{HostName: "github.com", Via: agent.ViaWSL, Remote: "Ubuntu", Time: now},
		{HostName: "[10.0.0.1]:2222", Time: now.Add(-time.Minute)},
		{HostName: "[10.0.0.9]:2222", Time: now.Add(-2 * time.Minute)},
		{HostName: "github.com", Via: agent.ViaWSL, Remote: "Debian", Time: now.Add(-3 * time.Minute)},
		{HostName: "unknown.example.com", Time: now},
	}
	var got []string
	for _, c := range connectionsOf(src, recent) {
		got = append(got, strings.Join(connectionRow(c), "|"))
	}
	when := func(d time.Duration) string { return whenLabel(now.Add(d)) }
	want := []string{
		"WSL Ubuntu (stopped)|git|github.com||" + when(0),
		"Windows|Bastion|10.0.0.1||" + when(-time.Minute),
		`MobaXterm|Lab\nas|10.0.0.9:2222|root|` + when(-2*time.Minute),
		"Windows|git|github.com||",
		"Windows|web|web.example.com||",
		"WSL Ubuntu (stopped)|box|box||",
		"PuTTY|a|||",
		"PuTTY|b|||",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	rows := connectionsOf(src, nil)
	if m := connectionsMatching(rows, "  UBUNTU "); len(m) != 2 {
		t.Errorf("matching the source: %d", len(m))
	}
	if m := connectionsMatching(rows, "root"); len(m) != 1 || m[0].Source != srcMoba {
		t.Errorf("matching the user: %+v", m)
	}
	if !src.equal(src) || src.equal(connectSources{Windows: src.Windows}) {
		t.Error("equal is wrong")
	}
	if got := connectionsEmpty(config.TrayConfig{PuTTY: true}); !strings.Contains(got, "MobaXterm and WSL") {
		t.Errorf("empty: %q", got)
	}
	if connectionsStatus(3, 1) != "1 of 3 connections match." || connectionsStatus(1, 1) != "1 connection." {
		t.Error("status")
	}
}

func TestWSLHostsKept(t *testing.T) {
	last := []wslSource{{Distro: "Ubuntu", Hosts: []sshconfig.Alias{{Name: "a", HostName: "a"}}, Socket: "/s"}, {Distro: "Gone", Socket: "/s"}, {Distro: "Debian", Socket: "/s"}}
	kept := decodeWSLHosts(encodeWSLHosts(append(last, wslSource{Distro: "-bad"})))
	if len(kept) != 3 || !kept[0].Stale || kept[0].Hosts[0].Name != "a" {
		t.Errorf("kept %+v", kept)
	}
	read := map[string]wslSource{"Arch": {Distro: "Arch", Socket: "/t"}}
	got := nextWSLHosts([]string{"Arch", "Debian", "Ubuntu"}, read, last, []string{"Arch", "Debian"})
	// Arch was read; Debian runs and has nothing now; Ubuntu is stopped; Gone
	// is no longer installed.
	if len(got) != 2 || got[0].Distro != "Arch" || got[0].Stale || got[1].Distro != "Ubuntu" || !got[1].Stale {
		t.Errorf("got %+v", got)
	}
}

func TestOpenCommand(t *testing.T) {
	all := func(name string) string { return `C:\bin\` + name }
	conhost := config.TrayConfig{Terminal: config.TerminalConhost}
	wsl := connection{Source: srcWSL, Distro: "Ubuntu", Name: "box", Socket: "/home/me/.ssh/s.sock", Relay: true}
	got, _, err := openCommand(config.TrayConfig{}, wsl, all)
	want := []string{`C:\bin\wt.exe`, "new-tab", `C:\bin\wsl.exe`, "-d", "Ubuntu", "--cd", "~", "--exec", "sh", "-c",
		strings.ReplaceAll(wslConnectScript, ";", `\;`), "sshush-connect", "/home/me/.ssh/s.sock", "relay", "box"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("wsl in wt: %q, %v", got, err)
	}
	if got, _, err := openCommand(config.TrayConfig{Terminal: "custom:alacritty -e %c"}, wsl, all); err != nil || got[0] != `C:\bin\alacritty` || got[2] != `C:\bin\wsl.exe` || got[len(got)-2] != "relay" {
		t.Errorf("wsl in a command: %q, %v", got, err)
	}
	if _, _, err := openCommand(config.TrayConfig{Terminal: "custom:alacritty -e ssh %h"}, wsl, all); err == nil || !strings.Contains(err.Error(), "%c") {
		t.Errorf("a command with no %%c: %v", err)
	}
	for _, bad := range []connection{
		{Source: srcWSL, Distro: "Ubuntu", Name: "box"},
		{Source: srcWSL, Distro: "-x", Name: "box", Socket: "/s"},
		{Source: srcWSL, Distro: "Ubuntu", Name: "-oProxyCommand=x", Socket: "/s"},
	} {
		if _, _, err := openCommand(conhost, bad, all); err == nil {
			t.Errorf("%+v was opened", bad)
		}
	}
	s := &mobaxterm.Session{Name: "nas", Folder: "Lab", Host: "10.0.0.9", Port: "2222", Command: "top; bash", ProxyType: mobaxterm.ProxySOCKS5}
	moba := connection{Source: srcMoba, Name: s.Label(), Host: s.Host, Moba: s}
	if got, _, err := openCommand(config.TrayConfig{}, moba, all); err != nil || !slices.Equal(got, []string{`C:\bin\mobaxterm.exe`, "-bookmark", `Lab\nas`}) {
		t.Errorf("in MobaXterm: %q, %v", got, err)
	}
	got, dropped, err := openCommand(config.TrayConfig{Terminal: config.TerminalConhost, MobaXtermOpen: config.MobaXtermOpenSSH}, moba, all)
	if want := []string{`C:\bin\conhost.exe`, `C:\bin\ssh.exe`, "-p", "2222", "-t", "10.0.0.9", "top; bash"}; err != nil || !slices.Equal(got, want) || !slices.Equal(dropped, []string{"SOCKS proxy"}) {
		t.Errorf("with ssh: %q, %q, %v", got, dropped, err)
	}
	got, _, _ = openCommand(config.TrayConfig{MobaXtermOpen: config.MobaXtermOpenSSH}, moba, all)
	if got[len(got)-1] != `top\; bash` {
		t.Errorf("wt would split the command: %q", got)
	}
	if got, _, err := openCommand(conhost, connection{Source: srcPuTTY, Name: "a b"}, all); err != nil || !slices.Equal(got, []string{`C:\bin\putty.exe`, "-load", "a b"}) {
		t.Errorf("putty: %q, %v", got, err)
	}
}

func TestConnectCommand(t *testing.T) {
	all := func(name string) string { return `C:\bin\` + name }
	noWT := func(name string) string {
		if name == "wt.exe" {
			return ""
		}
		return all(name)
	}
	for _, tc := range []struct {
		terminal, host string
		look           func(string) string
		want           []string
	}{
		{"", "web", all, []string{`C:\bin\wt.exe`, "new-tab", `C:\bin\ssh.exe`, "web"}},
		{"", "web", noWT, []string{`C:\bin\conhost.exe`, `C:\bin\ssh.exe`, "web"}},
		{"conhost", "web", all, []string{`C:\bin\conhost.exe`, `C:\bin\ssh.exe`, "web"}},
		{"wt", "web", noWT, nil},
		{"custom:alacritty -e ssh %h", "web", all, []string{`C:\bin\alacritty`, "-e", "ssh", "web"}},
		{`custom:"my term" --title "to %h" ssh %h`, "web", all, []string{`C:\bin\my term`, "--title", "to web", "ssh", "web"}},
		{"custom:alacritty", "web", all, nil},
		{"custom:%h", "web", all, nil},
		{`custom:"%h" x`, "web", all, nil},
		{"cmd", "web", all, nil},
		{"", "-oProxyCommand=calc", all, nil},
		{"", "web; calc", all, nil},
		{"", "", all, nil},
		{"", "web", func(string) string { return "" }, nil},
	} {
		got, err := connectCommand(tc.terminal, tc.host, tc.look)
		if !slices.Equal(got, tc.want) || (err == nil) != (tc.want != nil) {
			t.Errorf("%q to %q: %q, %v; want %q", tc.terminal, tc.host, got, err, tc.want)
		}
	}
	if got, err := puttyCommand("-x session", all); err != nil || !slices.Equal(got, []string{`C:\bin\putty.exe`, "-load", "-x session"}) {
		t.Errorf("putty: %q, %v", got, err)
	}
}

func TestUpdateState(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	u := updateState{now, "1.2.3", "1.2.2"}
	if got := decodeUpdateState(u.encode()); got != u {
		t.Errorf("got %+v", got)
	}
	if got := decodeUpdateState([]byte("junk")); got != (updateState{}) || !got.due(now) {
		t.Errorf("junk: %+v", got)
	}
	if u.due(now.Add(23*time.Hour)) || !u.due(now.Add(24*time.Hour)) || !u.due(now.Add(-time.Hour)) {
		t.Error("due at the wrong time")
	}
	if !installedByWinget(`C:\Users\a\AppData\Local\Microsoft\WinGet\Packages\x\sshush-tray.exe`) || installedByWinget(`C:\Program Files\sshush\sshush-tray.exe`) {
		t.Error("winget's installs are not told apart")
	}
}

func TestAppForm(t *testing.T) {
	c := config.TrayConfig{HotkeyLock: "win+alt+l", Terminal: "custom:x %h", PuTTY: true, CheckUpdates: true, FlashOnUse: true}
	index, command := terminalChoice(c.Terminal)
	got, problem := appForm{lock: c.HotkeyLock, terminal: index, command: " " + command, putty: true, updates: true, flash: true}.settings()
	if problem != "" || got != c {
		t.Errorf("got %+v, %q", got, problem)
	}
	for _, f := range []appForm{{terminal: index, command: "x"}, {lock: "win+alt+l", unlock: "win+alt+l"}} {
		if _, problem := f.settings(); problem == "" {
			t.Errorf("%+v has no problem", f)
		}
	}
	for i, choice := range terminalChoices[:3] {
		if got, _ := terminalChoice(choice.value); got != i {
			t.Errorf("%q is choice %d", choice.value, got)
		}
	}
}

func TestDroppedKeys(t *testing.T) {
	got := droppedKeys([]string{`C:\k\id_ed25519`, `C:\k\id_ed25519.PUB`, `C:\k`, `C:\k\known_hosts`, `C:\k\a.ppk`}, func(p string) bool { return p == `C:\k` })
	if !slices.Equal(got, []string{`C:\k\id_ed25519`, `C:\k\a.ppk`}) {
		t.Errorf("got %q", got)
	}
}

func TestFilterRows(t *testing.T) {
	rows := []vaultops.IdentityView{{Comment: "work laptop", Fingerprint: "SHA256:a"}, {Comment: "home", Fingerprint: "SHA256:b"}}
	s := MainState{Meta: map[string]agent.KeyMeta{"SHA256:b": {Tags: []string{"nas"}}}}
	for filter, want := range map[string]int{"": 2, "LAPTOP work": 1, "nas": 1, "sha256:": 2, "work nas": 0} {
		if got := filterRows(s, rows, filter); len(got) != want {
			t.Errorf("%q: %d rows, want %d", filter, len(got), want)
		}
	}
}

func TestFilterGivesItsPlaceToTheList(t *testing.T) {
	with := mainLayout(1000, 700, layoutMetrics{dpi: 96})
	without := mainLayout(1000, 700, layoutMetrics{dpi: 96, hidden: map[uint16]bool{idMainFilter: true, idMainFilterLabel: true}})
	if without[idMainList].h <= with[idMainList].h || without[idMainList].y >= with[idMainList].y {
		t.Error("the list keeps room for a filter that is not shown")
	}
	if overlaps(with[idMainFilter], with[idMainList]) || overlaps(with[idMainFilter], with[idMainFilterLabel]) {
		t.Error("the filter is over something")
	}
}

// TestDialogsTabInReadingOrder checks that the new windows' controls can be
// reached in the order they are read in, and each has an ID of its own.
func TestDialogsTabInReadingOrder(t *testing.T) {
	for name, b := range map[string][]uint16{"info": infoTemplate("1.2.3"), "host keys": hostsAddTemplate()} {
		_, offsets, ids, _, _ := readTemplate(t, b)
		seen := map[uint16]bool{}
		last := -1
		for i, id := range ids {
			if seen[id] {
				t.Errorf("%s: %d is there twice", name, id)
			}
			seen[id] = true
			y := int(int16(b[offsets[i]+5]))
			if y < last-2 { // a label is 2 below its field
				t.Errorf("%s: %d is read before the one before it", name, id)
			}
			last = y
		}
	}
}

// TestMainListsHaveNames checks that a screen reader has a name for each list
// and field of the main window: its own text, or that of the label before it.
func TestMainListsHaveNames(t *testing.T) {
	_, _, ids, classes, texts, names := readTemplateNames(t, mainTemplate())
	for i, id := range ids {
		if classes[i] != classEdit && classes[i] != classComboBox && names[i] != classListView {
			continue
		}
		if texts[i] == "" && (classes[i-1] != classStatic) {
			t.Errorf("control %d has no name", id)
		}
	}
}

func TestFlashedIconDiffers(t *testing.T) {
	icon, err := os.ReadFile("icons/keys.ico")
	if err != nil {
		t.Fatal(err)
	}
	a, err := badged(icon)
	if err != nil {
		t.Fatal(err)
	}
	b, err := flashed(icon)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Equal(a, b) || slices.Equal(icon, b) {
		t.Error("a flash cannot be told from the rest")
	}
}
