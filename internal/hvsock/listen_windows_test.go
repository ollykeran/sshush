package hvsock

import (
	"net"
	"testing"

	winio "github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
)

func TestMachineOf(t *testing.T) {
	const id = "c1e38b3e-d217-405b-a9f4-a5c1c0b6920e"
	for line, want := range map[string]string{
		" --vm-id {" + id + "} --handle 2128":                id,
		"wslhost.exe --distro-id {x} --vm-id {" + id + "} -": id,
		"--vm-id":             "",
		"--vm-id {not-an-id}": "",
		"":                    "",
	} {
		got, ok := machineOf(line)
		if ok != (want != "") || (ok && got.String() != want) {
			t.Errorf("%q: %v, %v", line, got, ok)
		}
	}
}

// Never a wildcard, whatever a command line says.
func TestKeep_refusesWildcards(t *testing.T) {
	s := &server{listeners: map[guid.GUID]net.Listener{}}
	n, err := s.keep([]guid.GUID{winio.HvsockGUIDWildcard(), winio.HvsockGUIDChildren(), winio.HvsockGUIDBroadcast(), winio.HvsockGUIDLoopback()})
	if n != 0 || err != nil {
		t.Errorf("listens for %d, %v", n, err)
	}
}
