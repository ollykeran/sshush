package agent

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	sshagent "golang.org/x/crypto/ssh/agent"
)

type fakeLocker struct{ p LockPolicy }

func (l *fakeLocker) Policy() LockPolicy     { return l.p }
func (l *fakeLocker) SetPolicy(p LockPolicy) { l.p = p }

// Only sshush's own front ends may change when the agent locks, or ask.
func TestLockPolicyOp(t *testing.T) {
	want := LockPolicy{OnSleep: true, MaxUnlocked: time.Hour}
	set, _ := json.Marshal(want)
	for _, tc := range []struct {
		client  Client
		payload []byte
		err     error
		changed bool
	}{
		{Client{Via: ViaPipe, Exe: `C:\x\sshush.exe`}, set, nil, true},
		{Client{Via: ViaPipe, Exe: `C:\x\sshush.exe`}, nil, nil, false},
		{Client{Via: ViaPipe, Exe: `C:\x\sshush.exe`}, []byte("{"), ErrBadRequest, false},
		{Client{Via: ViaPipe, Exe: `C:\x\sshush.exe`}, []byte(`{"idle":-1}`), ErrBadRequest, false},
		{Client{Via: ViaPipe, Exe: `C:\x\other.exe`}, set, ErrRefused, false},
		{Client{Via: ViaForwarded, Exe: `C:\x\sshush.exe`}, set, ErrRefused, false},
		{Client{Via: ViaPipe, Exe: `C:\x\other.exe`}, nil, ErrRefused, false},
	} {
		l := &fakeLocker{}
		a := WithClient(sshagent.NewKeyring().(sshagent.ExtendedAgent), tc.client, nil, WithLockPolicer(l))
		resp, err := a.Extension(ExtensionOp, EncodeOpRequest(OpLockPolicy, tc.payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeOpResponse(resp); !errors.Is(err, tc.err) {
			t.Errorf("%+v %q: %v, want %v", tc.client, tc.payload, err, tc.err)
		}
		if (l.p == want) != tc.changed {
			t.Errorf("%+v %q: policy %v", tc.client, tc.payload, l.p)
		}
	}
}
