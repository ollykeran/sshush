package wincng

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"

	ssh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows/registry"
)

// TestReadStore_dpapiRoundTrip writes a key into a store laid out as the
// Windows agent lays it out, under a temporary HKCU key, with its value
// protected by DPAPI, and reads it back.
func TestReadStore_dpapiRoundTrip(t *testing.T) {
	path := fmt.Sprintf(`Software\sshush-test-%x\agent\keys`, randomBytes(t, 6))
	t.Cleanup(func() { deleteTree(registry.CURRENT_USER, path[:len(`Software\sshush-test-`)+12]) })

	blob, _ := hex.DecodeString(pinnedEd25519Blob)
	priv, err := ParsePrivateBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	enc, err := protect(blob)
	if err != nil {
		t.Fatalf("CryptProtectData: %v", err)
	}
	sub, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\`+pinnedEd25519FP, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	must(t, sub.SetBinaryValue("", enc))
	must(t, sub.SetBinaryValue("pub", signer.PublicKey().Marshal()))
	must(t, sub.SetBinaryValue("comment", []byte("me@windows")))
	must(t, sub.SetDWordValue("type", 3))
	sub.Close()
	// A second entry whose value is not DPAPI data is reported, not fatal.
	bad, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\broken`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	must(t, bad.SetBinaryValue("", []byte("not dpapi")))
	bad.Close()

	got, err := ReadStore(path)
	if err != nil {
		t.Fatalf("ReadStore: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d keys, want 2", len(got))
	}
	var ok, broken bool
	for _, k := range got {
		switch k.Name {
		case pinnedEd25519FP:
			if k.Err != nil || k.Comment != "me@windows" || ssh.FingerprintSHA256(k.PublicKey) != pinnedEd25519FP || k.PrivateKey == nil {
				t.Fatalf("key = %+v", k)
			}
			ok = true
		case "broken":
			broken = k.Err != nil
		}
	}
	if !ok || !broken {
		t.Fatalf("ok=%v broken=%v", ok, broken)
	}

	if got, err := ReadStore(`Software\sshush-test-does-not-exist\keys`); err != nil || len(got) != 0 {
		t.Fatalf("missing store = %v, %v; want empty", got, err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func deleteTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ALL_ACCESS)
	if err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			deleteTree(root, path+`\`+n)
		}
	}
	_ = registry.DeleteKey(root, path)
}
