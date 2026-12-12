package securesign

import (
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ollykeran/sshush/internal/securemem"
	"golang.org/x/sys/windows"
)

// On Windows, RSA and ECDSA keys are signed with by CNG (BCrypt, in this
// process): the key goes from the vault's PKCS#8 into a key blob in secure
// memory, is imported for the one signature and destroyed, which has CNG
// wipe its copy. Go's crypto/rsa copies keys into buffers of its own that
// nothing wipes, and Windows has no runtime/secret.

var (
	bcrypt                = windows.NewLazySystemDLL("bcrypt.dll")
	procOpenAlgorithm     = bcrypt.NewProc("BCryptOpenAlgorithmProvider")
	procImportKeyPair     = bcrypt.NewProc("BCryptImportKeyPair")
	procSignHash          = bcrypt.NewProc("BCryptSignHash")
	procDestroyKey        = bcrypt.NewProc("BCryptDestroyKey")
	algorithms            sync.Map // name → handle, kept open
	errAlgorithmUnusable  = errors.New("securesign: CNG cannot sign with this key")
	rsaPrivateMagic       = uint32(0x32415352) // BCRYPT_RSAPRIVATE_MAGIC
	eccPrivateMagics      = map[int]uint32{256: 0x32534345, 384: 0x34534345, 521: 0x36534345}
	bcryptPadPKCS1        = uintptr(2)
	bcryptHashNames       = map[crypto.Hash]string{crypto.SHA1: "SHA1", crypto.SHA256: "SHA256", crypto.SHA384: "SHA384", crypto.SHA512: "SHA512"}
	bcryptRSAPrivateBlob  = windows.StringToUTF16Ptr("RSAPRIVATEBLOB")
	bcryptECCPrivateBlob  = windows.StringToUTF16Ptr("ECCPRIVATEBLOB")
	bcryptECDSAAlgorithms = map[int]string{256: "ECDSA_P256", 384: "ECDSA_P384", 521: "ECDSA_P521"}
)

func ntErr(what string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("securesign: %s: NTSTATUS %#x", what, uint32(r))
}

// algorithm is an open handle for the CNG algorithm name.
func algorithm(name string) (uintptr, error) {
	if h, ok := algorithms.Load(name); ok {
		return h.(uintptr), nil
	}
	var h uintptr
	r, _, _ := procOpenAlgorithm.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0, 0)
	if err := ntErr("open "+name, r); err != nil {
		return 0, err
	}
	if old, loaded := algorithms.LoadOrStore(name, h); loaded {
		return old.(uintptr), nil // another got there first; this one is left open
	}
	return h, nil
}

func signPKCS8(keyType string, der, digest []byte, hash crypto.Hash) ([]byte, error) {
	if procImportKeyPair.Find() != nil {
		return signGo(keyType, der, digest, hash)
	}
	rp, ep, err := ParsePKCS8(der)
	if err != nil {
		return nil, err
	}
	if rp != nil {
		return signRSA(rp, digest, hash)
	}
	if curveOf(keyType) != ep.Curve {
		return nil, errors.New("securesign: key is not of its public key's curve")
	}
	return signECDSA(ep, digest)
}

// put appends the uint32s to b, little-endian, as CNG's blob headers are.
func put(b []byte, v ...uint32) []byte {
	for _, x := range v {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func signRSA(k *RSAParts, digest []byte, hash crypto.Hash) ([]byte, error) {
	name, ok := bcryptHashNames[hash]
	if !ok {
		return nil, errAlgorithmUnusable
	}
	alg, err := algorithm("RSA")
	if err != nil {
		return nil, err
	}
	bits := new(big.Int).SetBytes(k.N).BitLen()
	// BCRYPT_RSAKEY_BLOB, then e, n, p and q, big-endian.
	blob := securemem.New(24 + len(k.E) + len(k.N) + len(k.P) + len(k.Q))
	defer securemem.Free(blob)
	b := put(blob[:0], rsaPrivateMagic, uint32(bits), uint32(len(k.E)), uint32(len(k.N)), uint32(len(k.P)), uint32(len(k.Q)))
	b = append(append(append(append(b, k.E...), k.N...), k.P...), k.Q...)
	info := &struct{ alg *uint16 }{windows.StringToUTF16Ptr(name)}
	defer runtime.KeepAlive(info)
	return signWith(alg, bcryptRSAPrivateBlob, b, digest, unsafe.Pointer(info), bcryptPadPKCS1, (bits+7)/8)
}

func signECDSA(k *ECParts, digest []byte) ([]byte, error) {
	bits := k.Curve.Params().BitSize
	alg, err := algorithm(bcryptECDSAAlgorithms[bits])
	if err != nil {
		return nil, err
	}
	size := (bits + 7) / 8
	if len(k.D) != size || len(k.Point) != 1+2*size {
		return nil, errPKCS8
	}
	// BCRYPT_ECCKEY_BLOB, then x, y and d.
	blob := securemem.New(8 + 3*size)
	defer securemem.Free(blob)
	b := put(blob[:0], eccPrivateMagics[bits], uint32(size))
	b = append(append(b, k.Point[1:]...), k.D...)
	sig, err := signWith(alg, bcryptECCPrivateBlob, b, digest, nil, 0, 2*size)
	if err != nil {
		return nil, err
	}
	return ecdsaBlob(new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])), nil
}

// signWith imports the key in blob, signs digest with it and destroys it,
// then clears what CNG left of the key on the thread's stack.
func signWith(alg uintptr, blobType *uint16, blob, digest []byte, pad unsafe.Pointer, flags uintptr, sigLen int) (sig []byte, err error) {
	securemem.Native(func() { sig, err = signWithCNG(alg, blobType, blob, digest, pad, flags, sigLen) })
	return sig, err
}

func signWithCNG(alg uintptr, blobType *uint16, blob, digest []byte, pad unsafe.Pointer, flags uintptr, sigLen int) ([]byte, error) {
	var key uintptr
	r, _, _ := procImportKeyPair.Call(alg, 0, uintptr(unsafe.Pointer(blobType)), uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), 0)
	if err := ntErr("import key", r); err != nil {
		return nil, err
	}
	defer procDestroyKey.Call(key)
	sig := make([]byte, sigLen)
	var n uint32
	r, _, _ = procSignHash.Call(key, uintptr(pad), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), flags)
	if err := ntErr("sign", r); err != nil {
		return nil, err
	}
	return sig[:n], nil
}
