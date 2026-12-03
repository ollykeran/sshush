package sshconfig

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAliases(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	path := write("config", `# comment
Include conf.d/*.conf
Host web db !bad *.corp -oProxyCommand=calc "quoted" a;b $(x)
    HostName %h.example.com
    HostName ignored.example.com
Match host only-matched exec "true"
    HostName matched.example.com
host=equals
	hostname = 10.0.0.1
Host "unterminated
Host *
    User me
Host web
    HostName later.example.com
Include missing.conf config
`)
	write("conf.d/a.conf", "Host included\r\n  HostName inc.example.com\r\n")
	got, files := Aliases(path)
	want := []Alias{{"included", "inc.example.com"}, {"web", "web.example.com"}, {"db", "db.example.com"}, {"quoted", "quoted.example.com"}, {"equals", "10.0.0.1"}}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if len(files) != 2 { // itself is included once
		t.Errorf("files %q", files)
	}
	if got, _ := Aliases(filepath.Join(dir, "gone")); len(got) != 0 {
		t.Errorf("a missing file names %v", got)
	}
}

// A distro's config names its own paths; they are found under its root.
func TestAliasesIn(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	path := write("home/me/.ssh/config", "Include ~/.ssh/home.d/*\nInclude /etc/ssh/abs.conf\nInclude rel.conf\nHost main\n")
	write("home/me/.ssh/home.d/x", "Host fromhome\n")
	write("etc/ssh/abs.conf", "Host fromabs\n")
	write("home/me/.ssh/rel.conf", "Host fromrel\n")
	got, files := AliasesIn(path, PathMap{Root: root, Home: "/home/me"})
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	if want := []string{"fromhome", "fromabs", "fromrel", "main"}; !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	if len(files) != 4 {
		t.Errorf("files %q", files)
	}
}

// A config that ~/.ssh/config links to includes relative to ~/.ssh, not to
// where it is.
func TestAliasesInLinkedConfig(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"dots/ssh_config": "Include rel.conf\nHost main\n", "home/me/.ssh/rel.conf": "Host fromrel\n"} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := AliasesIn(filepath.Join(root, "dots", "ssh_config"), PathMap{Root: root, Home: "/home/me"})
	if len(got) != 2 || got[0].Name != "fromrel" {
		t.Errorf("got %+v", got)
	}
}
