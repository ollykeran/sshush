package tray

import (
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/mobaxterm"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/ollykeran/sshush/internal/version"
	"golang.org/x/sys/windows"
)

// TestDemoShots takes the pictures of the tray for the README and the Store
// (see demos/README.md), as PNGs in the directory SSHUSH_DEMO_SHOTS. It shows
// the tray's real windows, on the tests' desktop, for a real sshushd with a
// home, a config and keys made for it. The running tray and agent, and the
// user's keys and settings, have no part in it. SSHUSH_DEMO_BIN has the sshush
// programs.
func TestDemoShots(t *testing.T) {
	out, bin := os.Getenv("SSHUSH_DEMO_SHOTS"), os.Getenv("SSHUSH_DEMO_BIN")
	if out == "" || bin == "" {
		t.Skip("set SSHUSH_DEMO_SHOTS and SSHUSH_DEMO_BIN to take the pictures")
	}
	d := newDemo(t, bin)
	for _, theme := range []ThemeChoice{ThemeDark, ThemeLight} {
		setThemeChoice(theme)
		d.mainWindow(t, filepath.Join(out, string(theme)), false)
		d.mainWindow(t, filepath.Join(out, string(theme)+"-wide"), true) // for the Store
		d.approval(t, filepath.Join(out, string(theme)))
	}
	setThemeChoice(ThemeDark)
	d.unlock(t, filepath.Join(out, string(ThemeDark)))
	if os.Getenv("SSHUSH_DEMO_EXTRA") == "1" {
		d.sshush(t, demoPassphrase+"\n", "unlock") // d.unlock left it locked
		for _, theme := range []ThemeChoice{ThemeDark, ThemeLight} {
			setThemeChoice(theme)
			d.extra(t, filepath.Join(out, string(theme)+"-extra"))
		}
	}
}

const demoPassphrase = "demo-passphrase"

// demo is the fixture: an unlocked vault with a few keys, served by sshushd.
type demo struct {
	home, pipe, bin string
	env             []string
	venv            vaultops.Env
}

func newDemo(t *testing.T, bin string) *demo {
	t.Helper()
	// Where no account's name is in the paths that the pictures show.
	home, err := os.MkdirTemp(os.Getenv("PUBLIC"), "sshush-demo-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	conf := filepath.Join(home, ".config", "sshush")
	for _, dir := range []string{conf, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	d := &demo{home: home, pipe: `\\.\pipe\sshush-demo`, bin: bin}
	config := filepath.Join(conf, "config.toml")
	for k, v := range map[string]string{
		"USERPROFILE": home, "HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "XDG_RUNTIME_DIR": conf, "SSHUSH_CONFIG": config,
		"SSH_AUTH_SOCK": d.pipe, "GIT_CONFIG_NOSYSTEM": "1", "SSHUSH_PROFILE": "",
	} {
		t.Setenv(k, v)
	}
	d.env = os.Environ()
	vaultFile := filepath.Join(conf, "vault.json")
	d.write(t, config, `[agent]
socket_path = '`+d.pipe+`'
type = "vault"
pageant_emulation = false
cygwin_socket = ""
hyperv_port = 0

[vault]
vault_path = "~/.config/sshush/vault.json"
`)
	// By sshush itself: the tests' key derivation is not the one sshushd has.
	d.sshush(t, demoPassphrase+"\n"+demoPassphrase+"\n", "vault", "init")

	daemon := exec.Command(filepath.Join(bin, "sshushd.exe"))
	daemon.Env = d.env
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Process.Kill(); _ = daemon.Wait() })
	var s *agent.Session
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if s, err = agent.Open(d.pipe); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	s.Close()
	// Through sshush itself, so that the Activity page shows what a user's does.
	d.sshush(t, demoPassphrase+"\n", "unlock")
	for _, k := range []struct{ file, comment, typ string }{
		{"id_ed25519", "alex@laptop", "ed25519"}, {"github", "github", "ed25519"},
		{"work", "alex@work", "ed25519"}, {"deploy", "deploy@ci", "ecdsa"}, {"legacy", "old-server", "rsa"},
	} {
		path := filepath.Join(home, ".ssh", k.file)
		d.run(t, "", "ssh-keygen", "-q", "-t", k.typ, "-N", "", "-C", k.comment, "-f", path)
		d.sshush(t, "", "vault", "add", path)
	}
	d.sshush(t, "", "vault", "tag", "github", "code", "personal")
	d.sshush(t, "", "vault", "note", "github", "Also signs my commits")
	d.sshush(t, "", "vault", "tag", "alex@work", "work", "production")

	// The Settings page shows them on, as they are unless turned off. The daemon,
	// which has started, never reads this: it would answer beside the user's.
	d.write(t, config, strings.NewReplacer("pageant_emulation = false", "", `cygwin_socket = ""`, "").Replace(d.read(t, config)))

	// Something for the Activity page: signatures by real programs.
	msg := filepath.Join(home, "message")
	for i, key := range []string{"id_ed25519", "github", "work", "github", "deploy"} {
		d.write(t, msg, strings.Repeat("x", i+1))
		_ = os.Remove(msg + ".sig")
		d.run(t, "", "ssh-keygen", "-q", "-Y", "sign", "-n", "git", "-f", filepath.Join(home, ".ssh", key+".pub"), msg)
	}
	hostKey := strings.Fields(d.read(t, filepath.Join(home, ".ssh", "deploy.pub")))
	var hosts strings.Builder
	for _, h := range []string{"bastion.corp.example", "git.corp.example", "build-01.corp.example", "build-02.corp.example", "[nas.home.example]:2222"} {
		hosts.WriteString(h + " " + hostKey[0] + " " + hostKey[1] + "\n")
	}
	d.write(t, filepath.Join(home, ".ssh", "known_hosts"), hosts.String())

	d.venv = vaultops.Env{VaultPath: vaultFile, AgentVaultPath: vaultFile, SocketPath: d.pipe, HelloFile: filepath.Join(conf, "hello.bin")}
	saveSetting(wizardValue, []byte{1}) // not due
	stub(t, &osHelloAvailable, func() error { return nil })
	stub(t, &osAskDistros, func(context.Context, doctor.System) []wslDistro {
		return []wslDistro{{doctor.Distro{Name: "Ubuntu", Relay: version.Version, Answers: true, Transport: "vsock"}, true},
			{doctor.Distro{Name: "Debian"}, true}, {doctor.Distro{Name: "Arch"}, false}}
	})
	stub(t, &osToast, func(string) {})
	return d
}

func (d *demo) write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (d *demo) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sshush runs sshush. What it copies goes nowhere: not to the user's clipboard.
func (d *demo) sshush(t *testing.T, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command(filepath.Join(d.bin, "sshush.exe"), args...)
	cmd.Env, cmd.Stdin = append(d.env, "SSHUSH_COPY_CMD=sort.exe"), strings.NewReader(stdin)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sshush %v: %v: %s", args, err, b)
	}
}

// run runs one of Windows' OpenSSH programs.
func (d *demo) run(t *testing.T, stdin, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", name+".exe"), args...)
	cmd.Env, cmd.Stdin = d.env, strings.NewReader(stdin)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, b)
	}
	return string(b)
}

func (d *demo) tray() *tray {
	t := &tray{env: d.venv, kick: make(chan struct{}, 1), recheck: make(chan struct{}, 1), redraw: make(chan struct{}, 1),
		flashes: make(chan struct{}, 1), connects: make(chan struct{}, 1), updates: make(chan struct{}, 1),
		approvalKick: make(chan struct{}, 1)}
	t.sources.Store(&demoSources)
	return t
}

// demoSources is what the Connections page lists.
var demoSources = connectSources{
	Windows: []sshconfig.Alias{{Name: "bastion", HostName: "bastion.corp.example"}, {Name: "git", HostName: "git.corp.example"},
		{Name: "build-01", HostName: "build-01.corp.example"}, {Name: "build-02", HostName: "build-02.corp.example"}},
	WSL: []wslSource{{Distro: "Ubuntu", Socket: "/home/me/.ssh/sshush-windows.sock", Relay: true,
		Hosts: []sshconfig.Alias{{Name: "devbox", HostName: "devbox.lan"}, {Name: "gpu", HostName: "10.0.0.40"}}},
		{Distro: "Debian", Socket: "/home/me/.ssh/sshush-windows.sock", Stale: true, Hosts: []sshconfig.Alias{{Name: "pi", HostName: "pi.lan"}}}},
	PuTTY: []string{"router"},
	Moba:  []mobaxterm.Session{{Name: "nas", Folder: "Home", Host: "nas.home.example", Port: "2222", User: "admin"}},
}

// demoPages are the main window's pages, by the name of their pictures.
var demoPages = []struct {
	name string
	tab  int
}{{"keys", idMainTabKeys}, {"vault", idMainTabVault}, {"activity", idMainTabActivity}, {"known-hosts", idMainTabHosts}, {"connections", idMainTabConnections}, {"settings", idMainTabSettings}}

// openMain opens the main window, at its first size or at w by h, and returns
// it with what closes it. A window restores the size the last one had, so each
// starts with none kept.
func (d *demo) openMain(t *testing.T, tr *tray, w, h int) (*testDialog, func()) {
	t.Helper()
	saveSetting(placementValue, nil)
	u := onDesktop(t, func() { _ = showMainWindow(tr) })
	win := u.dialog()
	if w != 0 {
		procSetWindowPos.Call(win.hwnd, 0, 0, 0, uintptr(w), uintptr(h), swpNoZOrderActivate)
	}
	tr.watchAgent()
	time.Sleep(1500 * time.Millisecond)
	return win, func() { win.close(); u.wait() }
}

// page shows a page, on Keys with the key in a row selected.
func (d *demo) page(w *testDialog, tab, row int) {
	w.click(tab)
	time.Sleep(700 * time.Millisecond)
	if tab == idMainTabKeys {
		sel := lvItem{mask: 8, state: 3, stateMask: 3}
		procSendMessageW.Call(w.item(idMainList), lvmFirst+43, uintptr(row), uintptr(unsafe.Pointer(&sel)))
		time.Sleep(300 * time.Millisecond)
	}
}

// mainWindow pictures each page of the main window, at its first size or wide.
func (d *demo) mainWindow(t *testing.T, out string, wide bool) {
	cw, ch := 0, 0
	if wide {
		cw, ch = 1496, 857
	}
	w, done := d.openMain(t, d.tray(), cw, ch)
	for _, p := range demoPages {
		d.page(w, p.tab, 1)
		shoot(t, w.hwnd, filepath.Join(out, p.name+".png"))
	}
	done()
}

// extra pictures what the README and the Store do not show, for whoever
// changes the tray to look at: see SSHUSH_DEMO_EXTRA.
func (d *demo) extra(t *testing.T, out string) {
	file := func(name string) string { return filepath.Join(out, name+".png") }

	// As small as it goes: the window says what its least is.
	w, done := d.openMain(t, d.tray(), 1, 1)
	for _, p := range demoPages {
		d.page(w, p.tab, 1)
		shoot(t, w.hwnd, file("min-"+p.name))
	}
	done()

	// The list with the focus.
	w, done = d.openMain(t, d.tray(), 0, 0)
	d.page(w, idMainTabKeys, 1)
	w.send(w.hwnd, wmNextDlgCtl, w.item(idMainList), 1)
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("keys-focused"))
	activeMain.setStatus("Not saved: the file is open in another program.", true)
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("keys-error"))
	done()

	d.keyStates(t, file)
	d.categories(t, file)
	d.hostsAdd(t, file)
	d.activitySorted(t, file)

	// The log panel, and the main window with it.
	w, done = d.openMain(t, d.tray(), 0, 0)
	w.click(idMainLogPanel)
	time.Sleep(700 * time.Millisecond)
	shoot(t, w.hwnd, file("log-main"))
	shoot(t, activeMain.panel.hwnd, file("log-panel"))
	w.click(idMainLogPanel)
	done()

	// A key that is not loaded, then that key selected. Loaded keys come first.
	s, err := agent.Open(d.pipe)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := vaultops.List(d.venv)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range listed.Identities {
		if id.Comment == "old-server" {
			err = vault.SessionUnload(s, id.Fingerprint)
		}
	}
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	w, done = d.openMain(t, d.tray(), 0, 0)
	d.page(w, idMainTabKeys, 1)
	shoot(t, w.hwnd, file("keys-unloaded"))
	d.page(w, idMainTabKeys, 4)
	shoot(t, w.hwnd, file("keys-unloaded-selected"))
	done()
	d.sshush(t, "", "vault", "load", "old-server")

	// With no agent, and then with a locked one.
	gone := d.tray()
	gone.env.SocketPath += "-none"
	w, done = d.openMain(t, gone, 0, 0)
	for _, p := range demoPages[:2] {
		d.page(w, p.tab, 0)
		shoot(t, w.hwnd, file("no-agent-"+p.name))
	}
	done()
	if s, err = agent.Open(d.pipe); err != nil {
		t.Fatal(err)
	}
	err = s.Lock(nil)
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	w, done = d.openMain(t, d.tray(), 0, 0)
	for _, p := range demoPages[:2] {
		d.page(w, p.tab, 0)
		shoot(t, w.hwnd, file("locked-"+p.name))
	}
	done()
	d.sshush(t, demoPassphrase+"\n", "unlock")

	for name, r := range demoRequests() {
		d.ask(t, r, file("approval-"+name))
	}
}

// hostsAdd pictures Known hosts sorted by host, from the last, and the dialog
// that adds to it, empty and with an error.
func (d *demo) hostsAdd(t *testing.T, file func(string) string) {
	t.Helper()
	w, done := d.openMain(t, d.tray(), 0, 0)
	d.page(w, idMainTabHosts, 0)
	for range 2 {
		click := nmListView{hdr: nmHdr{idFrom: idHostsList, code: lvnColumnClick}}
		w.send(w.hwnd, wmNotify, idHostsList, uintptr(unsafe.Pointer(&click)))
	}
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("hosts-sorted"))
	for _, row := range []int{0, 2, 3} {
		sel := lvItem{stateMask: lvisSelected, state: lvisSelected}
		procSendMessageW.Call(w.item(idHostsList), lvmSetItemState, uintptr(row), uintptr(unsafe.Pointer(&sel)))
	}
	w.send(w.hwnd, wmNextDlgCtl, w.item(idHostsList), 1)
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("hosts-selected"))
	done()

	for _, s := range []struct{ name, host, hostErr, lines, linesErr string }{
		{name: "hosts-add"},
		{name: "hosts-add-error", host: "build-03.corp.example", hostErr: "Could not ask build-03.corp.example for its keys: it refused the connection."},
		{name: "hosts-add-lines", lines: "build-03.corp.example ssh-ed25519 AAAA\r\nnot a key", linesErr: "Line 1 is not a line of known_hosts."},
	} {
		hostsAddDialog.host, hostsAddDialog.hostErr, hostsAddDialog.lines, hostsAddDialog.linesErr = s.host, s.hostErr, s.lines, s.linesErr
		u := onDesktop(t, func() { _, _ = runTemplate(0, hostsAddTemplate(), hostsAddDialogProc) })
		dl := u.dialog()
		time.Sleep(500 * time.Millisecond)
		shoot(t, dl.hwnd, file(s.name))
		dl.escape()
		u.wait()
	}
	hostsAddDialog.host, hostsAddDialog.hostErr, hostsAddDialog.lines, hostsAddDialog.linesErr = "", "", "", ""
}

// activitySorted pictures Activity sorted by key, and filtered by letters of
// a word that are not side by side.
func (d *demo) activitySorted(t *testing.T, file func(string) string) {
	t.Helper()
	w, done := d.openMain(t, d.tray(), 0, 0)
	d.page(w, idMainTabActivity, 0)
	click := nmListView{hdr: nmHdr{idFrom: idActList, code: lvnColumnClick}, subItem: 3}
	w.send(w.hwnd, wmNotify, idActList, uintptr(unsafe.Pointer(&click)))
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("activity-sorted"))
	setText(w.item(idActFilter), "sgn gthb")
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("activity-filtered"))
	done()
}

// keyStates pictures the details pane's views and states.
func (d *demo) keyStates(t *testing.T, file func(string) string) {
	t.Helper()
	listed, err := vaultops.List(d.venv)
	if err != nil {
		t.Fatal(err)
	}
	policy := func(name string, p agent.KeyPolicy) {
		s, err := agent.Open(d.pipe)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, id := range listed.Identities {
			if id.Comment == name {
				err = s.SetKeyPolicy(id.Fingerprint, p)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	policy("github", agent.KeyPolicy{Confirm: true})
	policy("alex@work", agent.KeyPolicy{Forward: agent.ForwardAsk, Hosts: []string{"SHA256:0yTDenkMJfOyYgJRNjGfdWlIcSFUp/AiCDNGa0I59Dw"}})
	for _, size := range []struct {
		name string
		w, h int
	}{{"", 0, 0}, {"min-", 1, 1}} {
		w, done := d.openMain(t, d.tray(), size.w, size.h)
		d.page(w, idMainTabKeys, 1)
		shoot(t, w.hwnd, file(size.name+"keys-asks"))
		w.click(idKeyTabData)
		time.Sleep(300 * time.Millisecond)
		shoot(t, w.hwnd, file(size.name+"keys-data"))
		w.click(idKeyTabDetails)
		d.page(w, idMainTabKeys, 2)
		shoot(t, w.hwnd, file(size.name+"keys-limits"))
		w.typeText(idKeyNotes, "For the build servers.")
		time.Sleep(300 * time.Millisecond)
		shoot(t, w.hwnd, file(size.name+"keys-unsaved"))
		w.send(w.hwnd, wmNextDlgCtl, w.item(idKeyExpires), 1)
		w.typeText(idKeyExpires, "soon")
		w.send(w.hwnd, wmNextDlgCtl, w.item(idKeyNotes), 1) // wrong once it is left
		time.Sleep(300 * time.Millisecond)
		shoot(t, w.hwnd, file(size.name+"keys-field-error"))
		onWindow(w, func() { activeMain.draft = detailDraft{}; activeMain.updateButtons() })
		done()
	}
	w, done := d.openMain(t, d.tray(), 0, 0)
	d.page(w, idMainTabKeys, 1)
	w.typeText(idKeyNotes, "For the build servers.")
	onWindow(w, func() {
		activeMain.state.Policies, activeMain.state.Meta, activeMain.state.Backend.VaultLocked = nil, nil, true
		activeMain.fill(activeMain.keepKey())
		activeMain.updateButtons()
	})
	shoot(t, w.hwnd, file("keys-locked-unsaved"))
	onWindow(w, func() { activeMain.draft = detailDraft{} })
	done()
	policy("github", agent.KeyPolicy{})
	policy("alex@work", agent.KeyPolicy{})
}

// categories pictures the Settings page's categories, and what can be wrong.
func (d *demo) categories(t *testing.T, file func(string) string) {
	t.Helper()
	for _, size := range []struct {
		name string
		w, h int
	}{{"", 0, 0}, {"min-", 1, 1}} {
		w, done := d.openMain(t, d.tray(), size.w, size.h)
		w.click(idMainTabSettings)
		time.Sleep(700 * time.Millisecond)
		for i, name := range []string{"general", "agent", "keys", "wsl", "approval", "notifications", "shortcuts", "connect"} {
			onWindow(w, func() { activeMain.selectCategory(i); activeMain.updateButtons(); activeMain.categoryShown() })
			time.Sleep(300 * time.Millisecond)
			shoot(t, w.hwnd, file(size.name+"settings-"+name))
		}
		onWindow(w, func() {
			activeMain.app.caption, activeMain.app.problem = idAppCommandCaption, "The command needs %h, where the host goes, or %c, where the command goes."
			activeMain.updateButtons()
		})
		shoot(t, w.hwnd, file(size.name+"settings-connect-error"))
		onWindow(w, func() {
			activeMain.selectCategory(catAgent)
			activeMain.settings.edit.SocketPath = "nowhere"
			activeMain.fillSettings()
			activeMain.updateButtons()
		})
		time.Sleep(300 * time.Millisecond)
		shoot(t, w.hwnd, file(size.name+"settings-agent-error"))
		onWindow(w, func() { activeMain.settings.edit = cloneSettings(activeMain.settings.saved) })
		done()
	}
	u := onDesktop(t, func() {
		_, _ = askRevoke(0, []string{"github  git.exe < Code.exe  until 17:30, or a lock, user switch or sleep before then",
			"alex@work  every program on this machine  until a lock, user switch or sleep"})
	})
	w := u.dialog()
	time.Sleep(300 * time.Millisecond)
	shoot(t, w.hwnd, file("remembered-approvals"))
	w.escape()
	u.wait()
}

// demoRequest is an ordinary request for approval.
func demoRequest() agent.ApprovalRequest {
	return agent.ApprovalRequest{
		ID: "demo", KeyFP: "SHA256:0mXc1hJ0oV0r8mWb2fO7cQk9yYd3tN5uZ4eS6gLpAaE", KeyComment: "github", HostName: "github.com",
		Cacheable: true, Expires: time.Now().Add(30 * time.Second),
		Client: agent.Client{Via: agent.ViaPipe, Exe: `C:\Windows\System32\OpenSSH\ssh.exe`,
			Parents: "C:\\Program Files\\Git\\cmd\\git.exe\nC:\\Program Files\\Microsoft VS Code\\Code.exe"},
	}
}

// demoRequests are requests that are hard to show well.
func demoRequests() map[string]agent.ApprovalRequest {
	long, names, forwarded, wsl, once, padded := demoRequest(), demoRequest(), demoRequest(), demoRequest(), demoRequest(), demoRequest()
	long.Exe = `C:\Users\alex\AppData\Local\` + strings.Repeat(`a-long-folder-name\`, 12) + "ssh.exe"
	names.KeyComment = strings.Repeat("alex@a-long-machine-name ", 8)
	names.Parents = strings.TrimSuffix(strings.Repeat("C:\\tools\\a-long-program-name.exe\n", 12), "\n")
	forwarded.Via, forwarded.Remote, forwarded.Host = agent.ViaForwarded, "bastion.corp.example", "SHA256:0yTDenkMJfOyYgJRNjGfdWlIcSFUp/AiCDNGa0I59Dw"
	wsl.Via, wsl.Exe, wsl.Parents, wsl.Remote = agent.ViaWSL, "/usr/bin/ssh", "/usr/bin/git", "Ubuntu"
	once.Cacheable = false
	padded.HostName, padded.Exe = "", `C:\x`+strings.Repeat(" ", 160)+`For: github.com.exe`
	return map[string]agent.ApprovalRequest{"long-path": long, "long-names": names, "forwarded": forwarded, "wsl": wsl, "once": once, "padded": padded}
}

// approval pictures the dialog that asks before a key is used.
func (d *demo) approval(t *testing.T, out string) {
	t.Helper()
	d.ask(t, demoRequest(), filepath.Join(out, "approval.png"))
}

// ask pictures that dialog for r.
func (d *demo) ask(t *testing.T, r agent.ApprovalRequest, file string) {
	t.Helper()
	tr := d.tray()
	u := onDesktop(t, tr.answerApprovals)
	stub(t, &sendApproval, func(string, agent.ApprovalAnswer) error { return nil })
	tr.takeApprovals(agent.ApprovalState{Remember: agent.ScopeUntilLock, Pending: []agent.ApprovalRequest{r}})
	w := u.dialog()
	time.Sleep(700 * time.Millisecond)
	shoot(t, w.hwnd, file)
	tr.takeApprovals(agent.ApprovalState{})
	w.gone()
	close(tr.approvalKick)
	u.wait()
}

// unlock pictures the unlock dialog, and leaves the vault locked.
func (d *demo) unlock(t *testing.T, out string) {
	s, err := agent.Open(d.pipe)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Lock(nil); err != nil {
		t.Fatal(err)
	}
	tr := d.tray()
	u := onDesktop(t, func() { _ = tr.promptUnlock() })
	w := u.dialog()
	time.Sleep(500 * time.Millisecond)
	shoot(t, w.hwnd, filepath.Join(out, "unlock.png"))
	w.escape()
	u.wait()
}

// shoot saves a picture of a window on the tests' desktop, as it draws itself.
func shoot(t *testing.T, hwnd uintptr, file string) {
	t.Helper()
	errs := make(chan error, 1)
	go func() {
		goruntime.LockOSThread() // a desktop is a thread's; it ends with this
		errs <- func() error {
			desktop, err := testDesktop()
			if err != nil {
				return err
			}
			if r, _, e := testSetThreadDesktop.Call(desktop); r == 0 {
				return e
			}
			var rc [4]int32
			procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
			w, h := int(rc[2]-rc[0]), int(rc[3]-rc[1])
			// What Windows shows of it: the rest is for resizing it by.
			seen := rc
			windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmGetWindowAttribute").Call(hwnd, 9, uintptr(unsafe.Pointer(&seen)), 16)
			if seen == rc {
				seen = [4]int32{rc[0] + 8, rc[1], rc[2] - 8, rc[3] - 8}
			}
			visible := image.Rect(int(seen[0]-rc[0]), int(seen[1]-rc[1]), int(seen[2]-rc[0]), int(seen[3]-rc[1]))
			screen, _, _ := user32.NewProc("GetDC").Call(0)
			defer user32.NewProc("ReleaseDC").Call(0, screen)
			dc, _, _ := procCreateCompatibleDC.Call(screen)
			defer procDeleteDC.Call(dc)
			info := struct {
				size          uint32
				width, height int32
				planes, bits  uint16
				rest          [6]uint32
			}{size: 40, width: int32(w), height: int32(-h), planes: 1, bits: 32}
			var bits unsafe.Pointer
			bmp, _, e := procCreateDIBSection.Call(dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
			if bmp == 0 {
				return e
			}
			defer gdi32.NewProc("DeleteObject").Call(bmp)
			gdi32.NewProc("SelectObject").Call(dc, bmp)
			const renderFullContent = 2
			if r, _, e := user32.NewProc("PrintWindow").Call(hwnd, dc, renderFullContent); r == 0 {
				return e
			}
			px := unsafe.Slice((*[4]byte)(bits), w*h)
			img := image.NewRGBA(image.Rect(0, 0, w, h))
			for i, p := range px {
				img.SetRGBA(i%w, i/w, color.RGBA{R: p[2], G: p[1], B: p[0], A: 255})
			}
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				return err
			}
			f, err := os.Create(file)
			if err != nil {
				return err
			}
			defer f.Close()
			return png.Encode(f, img.SubImage(visible))
		}()
	}()
	if err := <-errs; err != nil && err != windows.ERROR_SUCCESS {
		t.Fatalf("%s: %v", file, err)
	}
}
