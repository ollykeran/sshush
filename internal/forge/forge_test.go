package forge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	ssh "golang.org/x/crypto/ssh"
)

func TestAdd(t *testing.T) {
	raw, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(raw)
	ctx := context.Background()
	for _, tc := range []struct {
		site    Site
		signing bool
		want    []string
	}{
		{GitHub, false, []string{"gh", "ssh-key", "add", "FILE", "--title", "a b (sshush)", "--type", "authentication"}},
		{GitHub, true, []string{"gh", "ssh-key", "add", "FILE", "--title", "a b (sshush)", "--type", "signing"}},
		{GitLab, false, []string{"glab", "ssh-key", "add", "FILE", "--title", "a b (sshush)"}},
		{GitLab, true, []string{"glab", "ssh-key", "add", "FILE", "--title", "a b (sshush)", "--usage-type", "signing"}},
	} {
		var got []string
		file := ""
		run := func(_ context.Context, name string, args ...string) (string, error) {
			if args[0] == "auth" {
				return "", nil
			}
			file = args[2]
			data, err := os.ReadFile(file)
			if err != nil || string(data) != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))+" a b\n" {
				t.Errorf("the file is %q, %v", data, err)
			}
			got = append([]string{name}, args...)
			return "", nil
		}
		if err := tc.site.Add(ctx, run, pub, "a\n b", tc.signing); err != nil {
			t.Fatal(err)
		}
		tc.want[3] = file
		if !slices.Equal(got, tc.want) {
			t.Errorf("ran %q, want %q", got, tc.want)
		}
		if _, err := os.Stat(file); err == nil {
			t.Error("left the file")
		}
	}

	fails := func(said string) Runner {
		return func(_ context.Context, _ string, args ...string) (string, error) {
			if args[0] == "auth" && said != "" {
				return "", nil
			}
			return said, errors.New("exit status 1")
		}
	}
	if err := GitHub.Add(ctx, fails(""), pub, "", false); !errors.Is(err, ErrByHand) {
		t.Errorf("signed out: %v", err)
	}
	if err := GitHub.Add(ctx, fails("HTTP 404: needs the admin:public_key scope"), pub, "", false); err == nil || !strings.Contains(err.Error(), "gh auth refresh") {
		t.Errorf("no scope: %v", err)
	}
	if err := GitHub.Add(ctx, fails("key is already in use"), pub, "", false); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Errorf("in use: %v", err)
	}
}
