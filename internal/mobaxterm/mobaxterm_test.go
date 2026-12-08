package mobaxterm

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/text/encoding/charmap"
)

// tail is what follows a session's connection fields, as MobaXterm 25 writes.
const tail = "#Cascadia Mono%14%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%-1%<>%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1%0%#0# #-1"

const ini = "[Misc]\r\n" +
	"top=#109#0%not.a.session%22%x%\r\n" +
	"[Bookmarks]\r\n" +
	"SubRep=\r\n" +
	"ImgNum=42\r\n" +
	"WSL-Debian=#149#14%Debian%\r\n" +
	"root=#109#0%10.0.0.1%22%<default>%%-1%-1%%%%%0%-1%0%%%-1%-1%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%-1%%%0%" + tail + "\r\n" +
	"\r\n" +
	"[Bookmarks_1]\r\n" +
	"SubRep=Lab\\Edge\r\n" +
	"ImgNum=221\r\n" +
	// An icon other than 109, and fewer fields, as older versions write.
	"old=#126#0%10.0.0.2%2222%root%%0%0%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1%%0%%%%0%-1%-1%0" + tail + "\r\n" +
	"rdp=#91#4%10.0.0.3%3389%%-1%\r\n" +
	"full= ; logout#109#0%10.0.0.4%22%admin%%-1%-1%tail -f /var/log/syslog__PTVIRG__ bash%bastion__PIPE__inner%22__PIPE__2200%jump__PIPE__%0%-1%0%_CurrentDrive_:\\keys\\id_ed25519%__PIPE___ProfileDir_\\g.ppk%-1%0%0%6%proxy.example%22%pu%0%0%1%%0%%%%0%-1%-1%-1%%%0%" + tail + "\r\n"

func TestParse(t *testing.T) {
	env := Env{CurrentDrive: "D", ProfileDir: `C:\Users\a`}
	got := Parse([]byte(ini), env)
	want := []Session{
		{Name: "root", Host: "10.0.0.1", Port: "22", X11: true, Compression: true, AgentForwarding: true, ProxyPort: "1080"},
		{Name: "old", Folder: `Lab\Edge`, Host: "10.0.0.2", Port: "2222", User: "root", ProxyPort: "1080"},
		{Name: "full", Folder: `Lab\Edge`, Host: "10.0.0.4", Port: "22", User: "admin", X11: true, Compression: true, AgentForwarding: true,
			Command: "tail -f /var/log/syslog; bash", Key: `D:\keys\id_ed25519`,
			Gateways:    []Hop{{"bastion", "22", "jump"}, {"inner", "2200", ""}},
			GatewayKeys: true, ProxyType: ProxySSHForward, ProxyHost: "proxy.example", ProxyPort: "22", ProxyUser: "pu"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got[2].Label() != `Lab\Edge\full` || got[0].Label() != "root" {
		t.Errorf("labels %q %q", got[2].Label(), got[0].Label())
	}
}

func TestParseWindows1252(t *testing.T) {
	enc, err := charmap.Windows1252.NewEncoder().String("[Bookmarks_2]\r\nSubRep=Café\r\nné=#109#0%h%22%u%\r\n")
	if err != nil {
		t.Fatal(err)
	}
	got := Parse([]byte(enc), Env{})
	if len(got) != 1 || got[0].Folder != "Café" || got[0].Name != "né" {
		t.Errorf("got %+v", got)
	}
}

func TestSSHArgs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		s       Session
		opts    []string
		command string
		dropped []string
	}{
		{"plain", Session{Host: "h", Port: "22"}, nil, "", nil},
		{"options", Session{Host: "h", Port: "2222", User: "u", X11: true, Compression: true, AgentForwarding: true, Key: `C:\k\id`},
			[]string{"-p", "2222", "-l", "u", "-X", "-C", "-A", "-i", `C:\k\id`}, "", nil},
		{"command", Session{Host: "h", Command: "top; bash"}, []string{"-t"}, "top; bash", nil},
		{"ppk", Session{Host: "h", Key: `C:\k\id.PPK`}, nil, "", []string{"PuTTY key file (the agent's keys are offered)"}},
		{"jumps", Session{Host: "h", ProxyType: ProxySSHForward, ProxyHost: "p", ProxyPort: "2200", ProxyUser: "pu",
			Gateways: []Hop{{"g1", "22", "u1"}, {"::1", "", ""}}, GatewayKeys: true},
			[]string{"-J", "pu@p:2200,u1@g1,[::1]"}, "", []string{"gateway keys (the agent's keys are offered)"}},
		{"bad gateway", Session{Host: "h", Gateways: []Hop{{"-oProxyCommand=x", "", ""}}}, nil, "", []string{"gateway -oProxyCommand=x"}},
		{"proxy command", Session{Host: "h", ProxyType: ProxySSHCommand, ProxyCommand: "nc -X 5 -x px %host %port"},
			[]string{"-o", "ProxyCommand=nc -X 5 -x px %h %p"}, "", nil},
		{"password proxy", Session{Host: "h", ProxyType: ProxyLocal, ProxyCommand: "x %pass"}, nil, "", []string{"proxy command"}},
		{"socks", Session{Host: "h", ProxyType: ProxySOCKS5}, nil, "", []string{"SOCKS proxy"}},
		{"http", Session{Host: "h", ProxyType: ProxyHTTP}, nil, "", []string{"HTTP proxy"}},
		{"bad user", Session{Host: "h", User: "-x"}, nil, "", []string{"user name"}},
	} {
		opts, command, dropped := tc.s.SSHArgs()
		if !slices.Equal(opts, tc.opts) || command != tc.command || !slices.Equal(dropped, tc.dropped) {
			t.Errorf("%s: %q %q %q; want %q %q %q", tc.name, opts, command, dropped, tc.opts, tc.command, tc.dropped)
		}
	}
}

func TestPaths(t *testing.T) {
	got := Paths(`C:\Users\a\AppData\Roaming`, `D:\Tools\MobaXterm.exe`)
	want := []string{
		filepath.Join(`C:\Users\a\AppData\Roaming`, "MobaXterm", "MobaXterm.ini"),
		filepath.Join(filepath.Dir(`D:\Tools\MobaXterm.exe`), "MobaXterm.ini"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Paths("", ""); got != nil {
		t.Errorf("got %q", got)
	}
}
