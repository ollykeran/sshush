package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestHostMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"github.com", "github.com", true},
		{"GitHub.com", "github.com", true},
		{"github.com", "xgithub.com", false},
		{"github.com", "[github.com]:2222", true},
		{"github.com:2222", "[github.com]:2222", true},
		{"[github.com]:2222", "[github.com]:2222", true},
		{"github.com:2222", "github.com", false},
		{"*.corp", "a.b.corp", true},
		{"*.corp", "corp", false},
		{"*.corp", "[a.corp]:22022", true},
		{"10.0.0.?", "10.0.0.7", true},
	} {
		if got := HostMatches([]string{tc.pattern}, tc.name); got != tc.want {
			t.Errorf("%s for %s: %v", tc.pattern, tc.name, got)
		}
	}
	if HostMatches(nil, "h") {
		t.Error("no pattern matches a host")
	}
}

// names has hostNames answer from the map for the test.
func names(t *testing.T, known map[string]string) {
	old := hostNames
	t.Cleanup(func() { hostNames = old })
	hostNames = func(key ssh.PublicKey, _ []string) []string {
		if n := known[ssh.FingerprintSHA256(key)]; n != "" {
			return []string{n}
		}
		return nil
	}
}

func TestOffered(t *testing.T) {
	k := NewKeysAgent(nil, "", nil)
	for _, c := range []string{"work", "home", "any"} {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		if err := k.Add(sshagent.AddedKey{PrivateKey: priv, Comment: c}); err != nil {
			t.Fatal(err)
		}
	}
	rules := WithHostRules(func(_, comment string) ([]string, bool) {
		hosts := map[string][]string{"work": {"*.corp"}, "home": {"github.com", "home"}}[comment]
		return hosts, hosts != nil
	})
	_, corp := testSigner(t)
	_, home := testSigner(t)
	_, other := testSigner(t)
	_, unknown := testSigner(t)
	names(t, map[string]string{ssh.FingerprintSHA256(corp.PublicKey()): "a.corp", ssh.FingerprintSHA256(home.PublicKey()): "home",
		ssh.FingerprintSHA256(other.PublicKey()): "other"})
	type hop struct {
		host       ssh.Signer
		forwarding bool
	}
	for name, tc := range map[string]struct {
		hops []hop
		want string
	}{
		"not bound":          {nil, "work home any"},
		"its host":           {[]hop{{corp, false}}, "work any"},
		"another's":          {[]hop{{home, false}}, "home any"},
		"nobody's":           {[]hop{{other, false}}, "any"},
		"not in known_hosts": {[]hop{{unknown, false}}, "work home any"},
		"forwarded":          {[]hop{{corp, true}}, "work home any"},
		"through corp":       {[]hop{{corp, true}, {home, false}}, "home any"},
	} {
		a := WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil, rules)
		for i, h := range tc.hops {
			if err := bindTo(t, a, h.host, name+string(rune('0'+i)), h.forwarding); err != nil {
				t.Fatal(err)
			}
		}
		list, err := a.List()
		var got []string
		for _, k := range list {
			got = append(got, k.Comment)
		}
		if err != nil || strings.Join(got, " ") != tc.want {
			t.Errorf("%s: offered %v, %v, want %s", name, got, err, tc.want)
		}
	}
	// The rules are no constraint on what a key may sign.
	a := WithClient(k, Client{Via: ViaPipe, Exe: "ssh"}, nil, rules)
	all, _ := k.List()
	if err := bindTo(t, a, home, "s", false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign(all[0], []byte("x")); err != nil {
		t.Errorf("sign: %v", err)
	}
}

// keeper is a keys agent that keeps hosts, as a vault does.
type keeper struct {
	*KDFLockedKeyring
	hosts map[string][]string
}

func (k keeper) KeyHosts(fp string) []string                 { return k.hosts[fp] }
func (k keeper) AllKeyHosts() (map[string][]string, error)   { return k.hosts, nil }
func (k keeper) SetKeyHosts(fp string, hosts []string) error { k.hosts[fp] = hosts; return nil }

func TestKeyHostsOps(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	k := keeper{NewKeysAgent(nil, "", nil), map[string][]string{}}
	if err := k.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "work"}); err != nil {
		t.Fatal(err)
	}
	op := func(a sshagent.ExtendedAgent, op byte, payload string) (string, error) {
		resp, err := a.Extension(ExtensionOp, EncodeOpRequest(op, []byte(payload)))
		if err != nil {
			t.Fatal(err)
		}
		data, err := DecodeOpResponse(resp)
		return string(data), err
	}
	sink := &memorySink{}
	a := WithClient(k, frontEndClient, sink)
	set := `{"key":"` + fp + `","hosts":["github.com"]}`
	if _, err := op(a, OpSetKeyHosts, set); err != nil || !slices.Equal(k.hosts[fp], []string{"github.com"}) {
		t.Errorf("set: %v, %v", k.hosts, err)
	}
	if got, err := op(a, OpKeyHosts, ""); err != nil || got != `{"`+fp+`":{"hosts":["github.com"]}}` {
		t.Errorf("listed %s, %v", got, err)
	}
	for _, bad := range []string{"", "{}", `{"key":"x","hosts":["a b"]}`, `{"key":"x","hosts":["a\nHost *"]}`, `{"key":"x","hosts":["!a"]}`} {
		if _, err := op(a, OpSetKeyHosts, bad); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The config comes first.
	ruled := WithClient(k, frontEndClient, nil, WithHostRules(func(string, string) ([]string, bool) { return []string{"cfg"}, true }))
	if got, err := op(ruled, OpKeyHosts, ""); err != nil || got != `{"`+fp+`":{"hosts":["cfg"],"from_config":true}}` {
		t.Errorf("with a rule: %s, %v", got, err)
	}
	// Not for any client, nor for an agent that keeps none.
	for _, c := range []Client{{Via: ViaPipe, Exe: "ssh"}, {Via: ViaForwarded, Exe: "sshush"}} {
		for _, o := range []byte{OpKeyHosts, OpSetKeyHosts} {
			if _, err := op(WithClient(k, c, nil), o, set); !errors.Is(err, ErrRefused) {
				t.Errorf("%+v: %v", c, err)
			}
		}
	}
	if _, err := op(WithClient(k.KDFLockedKeyring, frontEndClient, nil), OpSetKeyHosts, set); !errors.Is(err, ErrOpUnknown) {
		t.Errorf("keys agent: %v", err)
	}
}

func TestSSHSigIsRecorded(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := NewKeysAgent(nil, "", nil)
	sink := &memorySink{}
	a := WithClient(k, frontEndClient, sink)
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	list, _ := a.List()
	good := SSHSigData("git", "sha512", []byte("hash"))
	for want, data := range map[string][]byte{
		"sshsig:git": good,
		"":           good[:len(good)-1],
	} {
		if _, err := a.Sign(list[0], data); err != nil {
			t.Fatal(err)
		}
		last := sink.events[len(sink.events)-1]
		if last.Op != EventSign || last.Detail != want {
			t.Errorf("recorded %q, want %q", last.Detail, want)
		}
	}
}
