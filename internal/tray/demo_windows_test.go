package tray

import (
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
	"github.com/ollykeran/sshush/internal/vaultops"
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
	return &tray{env: d.venv, kick: make(chan struct{}, 1), recheck: make(chan struct{}, 1), redraw: make(chan struct{}, 1),
		flashes: make(chan struct{}, 1), connects: make(chan struct{}, 1), updates: make(chan struct{}, 1),
		approvalKick: make(chan struct{}, 1)}
}

// mainWindow pictures each page of the main window, at its first size or wide.
func (d *demo) mainWindow(t *testing.T, out string, wide bool) {
	tr := d.tray()
	u := onDesktop(t, func() { _ = showMainWindow(tr) })
	w := u.dialog()
	if wide {
		procSetWindowPos.Call(w.hwnd, 0, 0, 0, 1496, 857, swpNoZOrderActivate)
	}
	tr.watchAgent()
	time.Sleep(1500 * time.Millisecond)
	for _, p := range []struct {
		name string
		tab  int
	}{{"keys", idMainTabKeys}, {"vault", idMainTabVault}, {"activity", idMainTabActivity}, {"known-hosts", idMainTabHosts}, {"settings", idMainTabSettings}} {
		w.click(p.tab)
		time.Sleep(700 * time.Millisecond)
		if p.name == "keys" {
			sel := lvItem{mask: 8, state: 3, stateMask: 3}
			procSendMessageW.Call(w.item(idMainList), lvmFirst+43, 1, uintptr(unsafe.Pointer(&sel)))
			time.Sleep(300 * time.Millisecond)
		}
		shoot(t, w.hwnd, filepath.Join(out, p.name+".png"))
	}
	w.close()
	u.wait()
}

// approval pictures the dialog that asks before a key is used.
func (d *demo) approval(t *testing.T, out string) {
	tr := d.tray()
	u := onDesktop(t, tr.answerApprovals)
	tr.takeApprovals(agent.ApprovalState{Remember: agent.ScopeUntilLock, Pending: []agent.ApprovalRequest{{
		ID: "demo", KeyFP: "SHA256:0mXc1hJ0oV0r8mWb2fO7cQk9yYd3tN5uZ4eS6gLpAaE", KeyComment: "github", HostName: "github.com",
		Cacheable: true, Expires: time.Now().Add(30 * time.Second),
		Client: agent.Client{Via: agent.ViaPipe, Exe: `C:\Windows\System32\OpenSSH\ssh.exe`,
			Parents: "C:\\Program Files\\Git\\cmd\\git.exe\nC:\\Program Files\\Microsoft VS Code\\Code.exe"},
	}}})
	stub(t, &sendApproval, func(string, agent.ApprovalAnswer) error { return nil })
	w := u.dialog()
	time.Sleep(700 * time.Millisecond)
	shoot(t, w.hwnd, filepath.Join(out, "approval.png"))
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
