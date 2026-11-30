package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/style"
)

func writeLog(t *testing.T, events ...agent.Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.log")
	l := audit.New(audit.Options{File: path}, io.Discard)
	for _, e := range events {
		l.Record(e)
	}
	l.Close()
	return path
}

func runLogsWith(t *testing.T, path string, args ...string) (string, error) {
	t.Helper()
	style.SetPlainMode(true)
	t.Cleanup(func() { style.SetPlainMode(false) })
	cmd := newLogsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	withConfig(cmd, &config.Config{AgentType: config.AgentTypeKeys, SocketPath: filepath.Join(t.TempDir(), "none.sock"),
		Log: config.LogConfig{Level: "info", File: path}})
	err := runLogs(cmd, nil)
	return out.String(), err
}

func TestLogs_filters(t *testing.T) {
	now := time.Now()
	ev := func(ago time.Duration, via, fp, comment string) agent.Event {
		return agent.Event{Time: now.Add(-ago), Op: agent.EventSign, Client: agent.Client{Via: via}, KeyFP: "SHA256:" + fp, KeyComment: comment, Result: agent.ResultOK}
	}
	path := writeLog(t, ev(48*time.Hour, agent.ViaPipe, "AAA", "old"), ev(2*time.Hour, agent.ViaWSL, "BBB", "work"), ev(time.Minute, agent.ViaPipe, "BBB", "work"))
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, 3}, {[]string{"-n", "2"}, 2}, {[]string{"-n", "0"}, 3},
		{[]string{"--since", "1h"}, 1}, {[]string{"--since", "1d"}, 2},
		{[]string{"--via", "wsl"}, 1}, {[]string{"--key", "SHA256:B"}, 2}, {[]string{"--key", "AAA"}, 1}, {[]string{"--key", "work"}, 2},
		{[]string{"--key", "nope"}, 0}, {[]string{"-n", "1", "--via", "wsl"}, 1},
	} {
		out, err := runLogsWith(t, path, tc.args...)
		if got := strings.Count(out, "\n"); err != nil || got != tc.want {
			t.Errorf("%v: %d lines, %v; want %d\n%s", tc.args, got, err, tc.want, out)
		}
	}
	out, _ := runLogsWith(t, path, "--json", "-n", "1")
	var e agent.Event
	if err := json.Unmarshal([]byte(out), &e); err != nil || e.KeyComment != "work" {
		t.Errorf("json %q: %v", out, err)
	}
	for _, args := range [][]string{{"--since", "soon"}, {"--since", "-1h"}, {"--via", "carrier-pigeon"}} {
		if _, err := runLogsWith(t, path, args...); err == nil {
			t.Errorf("%v was taken", args)
		}
	}
}

func TestLogs_noLogYet(t *testing.T) {
	if _, err := runLogsWith(t, filepath.Join(t.TempDir(), "agent.log")); err == nil || !strings.Contains(err.Error(), "No agent log") {
		t.Errorf("err = %v", err)
	}
}
