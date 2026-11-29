package tui

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
	"github.com/ollykeran/sshush/internal/keys"
)

func TestCreateHardwareKeys(t *testing.T) {
	defer hw.Use((&hwemu.Device{}).Providers())()
	for _, typ := range hardwareKeyTypes {
		for opt := range optionsFor(typ) {
			s := newCreateTestScreen()
			s.width, s.height = 120, 40
			s.typeRow.Active = slices.Index(s.keyTypes, typ)
			s.syncKeyTypeChange()
			s.optionRow.Active = opt
			path := filepath.Join(t.TempDir(), keys.FileName(typ))
			s.pathIn.SetValue(path)
			_, cmd := s.doSave()
			runGenerate(t, s, cmd)
			if s.statusErr {
				t.Fatalf("%s %d: %s", typ, opt, s.status)
			}
			_, raw, _, err := keys.LoadKeyMaterial(path)
			if err != nil {
				t.Fatal(err)
			}
			i := raw.(*hw.Key).Info()
			if keys.IsTPMType(typ) && (i.PIN != (opt == 1) || i.Hello != (opt == 2)) || keys.IsSKType(typ) && i.PIN != (opt%2 == 1) {
				t.Errorf("%s %s: %+v", typ, optionsFor(typ)[opt], i)
			}
		}
	}
}

func TestCreateOffersOnlyWhatThereIs(t *testing.T) {
	defer hw.Use(hw.Providers{})()
	if s := newCreateTestScreen(); !slices.Equal(s.keyTypes, softwareKeyTypes) {
		t.Errorf("offers %v", s.keyTypes)
	}
}
