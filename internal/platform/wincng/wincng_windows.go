package wincng

import (
	"errors"
	"fmt"
	"unsafe"

	ssh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ReadStore reads every key in the Windows agent's store, which lives at
// path under HKEY_CURRENT_USER ([StorePath] for the real one). A store that
// does not exist reads as empty. Each key that cannot be read is returned
// with its Err set.
func ReadStore(path string) ([]Key, error) {
	root, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return nil, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, ErrAccessDenied
	case err != nil:
		return nil, fmt.Errorf("wincng: open HKCU\\%s: %w", path, err)
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("wincng: list HKCU\\%s: %w", path, err)
	}
	var out []Key
	for _, name := range names {
		out = append(out, readKey(root, name))
	}
	return out, nil
}

// ReadPublic reads the public key of every key in the Windows agent's store
// at path, without decrypting any. One that cannot be read is left nil.
func ReadPublic(path string) ([]ssh.PublicKey, error) {
	root, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return nil, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, ErrAccessDenied
	case err != nil:
		return nil, fmt.Errorf("wincng: open HKCU\\%s: %w", path, err)
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("wincng: list HKCU\\%s: %w", path, err)
	}
	out := make([]ssh.PublicKey, len(names))
	for i, name := range names {
		sub, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if blob, _, err := sub.GetBinaryValue("pub"); err == nil {
			if pub, err := ssh.ParsePublicKey(blob); err == nil {
				out[i] = pub
			}
		}
		sub.Close()
	}
	return out, nil
}

func readKey(root registry.Key, name string) Key {
	k := Key{Name: name}
	sub, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		k.Err = ErrAccessDenied
		return k
	}
	if err != nil {
		k.Err = fmt.Errorf("wincng: open %s: %w", name, err)
		return k
	}
	defer sub.Close()
	if c, _, err := sub.GetBinaryValue("comment"); err == nil {
		k.Comment = string(c)
	}
	if pub, _, err := sub.GetBinaryValue("pub"); err == nil {
		if k.PublicKey, err = ssh.ParsePublicKey(pub); err != nil {
			k.Err = fmt.Errorf("wincng: %s: parse public key: %w", name, err)
			return k
		}
	}
	enc, _, err := sub.GetBinaryValue("")
	if err != nil {
		k.Err = fmt.Errorf("wincng: %s: read key: %w", name, err)
		return k
	}
	plain, err := unprotect(enc)
	if err != nil {
		k.Err = fmt.Errorf("wincng: %s: decrypt key (it must be read as the user who added it): %w", name, err)
		return k
	}
	defer clear(plain)
	priv, err := ParsePrivateBlob(plain)
	if err == nil {
		err = checkMatches(priv, k.PublicKey)
	}
	if err != nil {
		k.Err = fmt.Errorf("%s: %w", name, err)
		return k
	}
	k.PrivateKey = priv
	if k.PublicKey == nil {
		if s, err := ssh.NewSignerFromKey(priv); err == nil {
			k.PublicKey = s.PublicKey()
		}
	}
	return k
}

// unprotect is CryptUnprotectData as the Windows agent calls it: no entropy,
// no flags, under the current user.
func unprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty value")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	plain := make([]byte, out.Size)
	copy(plain, unsafe.Slice(out.Data, out.Size))
	clear(unsafe.Slice(out.Data, out.Size))
	return plain, nil
}

// protect is CryptProtectData as the Windows agent calls it. Only tests use
// it: sshush never writes to the store.
func protect(data []byte) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}
