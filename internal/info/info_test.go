package info

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/doctor"
)

func TestRows(t *testing.T) {
	now := time.Now()
	i := Info{Version: "1.2.3", OS: "windows", Arch: "amd64", Socket: `\\.\pipe\sshush`, Pageant: true, Running: true, Mode: "vault", Keys: 3,
		Agent: &agent.Info{Version: "1.2.2", Started: now.Add(-3 * time.Hour), Signed: 7,
			Endpoints: []agent.Endpoint{{Via: agent.ViaPipe, Address: `\\.\pipe\sshush`}},
			Distros:   map[string]time.Time{"Ubuntu": now.Add(-2 * time.Minute), "evil\x1b[2J": now}}}
	text := Text(i.Rows(now), "\n")
	for _, want := range []string{"1.2.3", "vault, unlocked", "3h", "3 loaded", "7", `Named pipe \\.\pipe\sshush`, "Ubuntu, last 2m ago", "restart the agent", DocsURL} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Error("a distro's name drives the terminal")
	}
	if down := Text(Info{}.Rows(now), "\n"); !strings.Contains(down, "not running") || strings.Contains(down, "loaded") {
		t.Errorf("with no agent:\n%s", down)
	}
}

func TestDiagnosticsShortensTheHome(t *testing.T) {
	const home = `C:\Users\Jo Bloggs`
	i := Info{Config: home + `\.config\sshush\config.toml`, Vault: `c:/users/jo bloggs/v.json`, Log: `C:\Users\Jo Bloggsworth\x`}
	r := doctor.Report{{ID: "x", Result: doctor.Result{Status: doctor.Warn, Detail: `"C:\\Users\\Jo Bloggs\\a", /c/Users/Jo Bloggs/b and /mnt/c/Users/Jo Bloggs`}}}
	text, err := Diagnostics(i, r, home)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(strings.ReplaceAll(text, "Bloggsworth", "")), "bloggs") {
		t.Errorf("the home directory is still there:\n%s", text)
	}
	var out struct{ Info Info }
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Info.Config != `~\.config\sshush\config.toml` || out.Info.Vault != "~/v.json" || out.Info.Log != i.Log {
		t.Errorf("got %+v", out.Info)
	}
	if _, err := Diagnostics(Info{}, nil, ""); err != nil {
		t.Error(err)
	}
}
