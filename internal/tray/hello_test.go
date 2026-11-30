package tray

import (
	"errors"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/vaultops"
)

func TestHelloOf(t *testing.T) {
	serving := MainState{Reachable: true, Backend: agent.Backend{Mode: "vault"}, HelloMethod: quickunlock.Hello}
	with := func(f func(*MainState)) MainState { s := serving; f(&s); return s }
	for _, tc := range []struct {
		name  string
		state MainState
		want  HelloView
		says  string
	}{
		{"off", serving, HelloView{CanHello: true, CanSignIn: true, Label: helloLabel}, "always works"},
		{"hello", with(func(s *MainState) { s.Hello.Method = quickunlock.Hello }),
			HelloView{Hello: true, CanHello: true, CanSignIn: true, Label: helloLabel}, "This PC only"},
		{"sign-in", with(func(s *MainState) { s.Hello.Method = quickunlock.SignIn }),
			HelloView{SignIn: true, CanHello: true, CanSignIn: true, Label: helloLabel}, "Any program"},
		{"no hello here", with(func(s *MainState) { s.HelloMethod = "" }), HelloView{CanSignIn: true, Label: helloLabel}, "not set up"},
		{"tpm", with(func(s *MainState) { s.HelloMethod = quickunlock.TPM }),
			HelloView{CanHello: true, CanSignIn: true, Label: "Unlock with a TPM PIN"}, ""},
		{"stale", with(func(s *MainState) { s.Hello = vaultops.HelloStatus{Method: quickunlock.Hello, Stale: true} }),
			HelloView{CanHello: true, CanSignIn: true, Label: helloLabel}, "as it was"},
		{"damaged", with(func(s *MainState) { s.Hello.Err = errors.New("x") }),
			HelloView{CanHello: true, CanSignIn: true, Label: helloLabel}, "cannot be read"},
		{"stopped", MainState{HelloMethod: quickunlock.Hello}, HelloView{Label: helloLabel}, "while the agent serves"},
		// It can always be turned off.
		{"stopped, on", MainState{Hello: vaultops.HelloStatus{Method: quickunlock.Hello}}, HelloView{Hello: true, CanHello: true, Label: helloLabel}, ""},
	} {
		got := helloOf(tc.state)
		if !strings.Contains(strings.ToLower(got.Caption), strings.ToLower(tc.says)) || got.Caption == "" {
			t.Errorf("%s: says %q, want %q", tc.name, got.Caption, tc.says)
		}
		got.Caption = ""
		if got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestHelloUnlockDialogHasNoField(t *testing.T) {
	for _, m := range []quickunlock.Method{quickunlock.Hello, quickunlock.TPM} {
		spec := helloUnlockSpec(m)
		with := spec
		with.noField = false
		if len(inputTemplate(spec)) >= len(inputTemplate(with)) {
			t.Errorf("%s: it has a field", m)
		}
	}
}

func TestHelloFallback(t *testing.T) {
	for code, want := range map[vaultops.Code]bool{
		vaultops.CodeHelloStale: true, vaultops.CodeHelloFailed: false, vaultops.CodeNoAgent: false, vaultops.CodeAgentTooOld: true,
	} {
		if got := helloFallback(&vaultops.OpError{Code: code}); got != want {
			t.Errorf("code %d: %v", code, got)
		}
	}
	if helloOffNote("") != "" || helloOffNote(quickunlock.Hello) == "" {
		t.Error("helloOffNote")
	}
}
