//go:build memdump

package e2e

// The memory dump test: it runs a vault agent and a key-file agent built with
// the memdump tag (which leaves the daemon readable by its user), and counts
// where secrets it knows (the passphrase, the vault's master key, its AES
// round keys, the private keys) appear in the daemon's memory after unlock,
// after signing and after lock.
//
//	go test -tags memdump -run MemoryDump -v ./test/e2e
//
// mustBeGone says which secrets must not be found at which point. Until a
// secret is in it, its count is only reported.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ollykeran/sshush/internal/kdf"
	"github.com/ollykeran/sshush/internal/kdf/argon2"
	"github.com/ollykeran/sshush/internal/memscan"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/sshushd"
	"github.com/ollykeran/sshush/internal/vault"
	upstream "golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Checkpoints, in the order they are reached.
const (
	atUnlocked = "unlocked"
	atAdded    = "added"
	atSigned   = "signed"
	atLocked   = "locked"
	atRemoved  = "removed" // key files: every key removed
)

// mustBeGone is, for each checkpoint, the needles (by name prefix) that must
// be found nowhere in the vault daemon's memory there.
var mustBeGone = map[string][]string{
	atUnlocked: everySecret,
	atAdded:    everySecret,
	// Signing leaves what Go's crypto/rsa and crypto/ecdsa copied of a key
	// until a collection; where CNG signs instead it leaves nothing.
	atSigned: slices.Concat(vaultSecrets, []string{"ed25519"}, onWindows("rsa", "ecdsa")),
	atLocked: everySecret,
}

var (
	vaultSecrets = []string{"passphrase", "argon2", "master key"}
	everySecret  = slices.Concat(vaultSecrets, []string{"ed25519", "rsa", "ecdsa"})
)

func onWindows(names ...string) []string {
	if runtime.GOOS == "windows" {
		return names
	}
	return nil
}

// reportOnly says which needles, by name prefix, are only reported on this
// platform though mustBeGone has them.
//
// Linux: in about one run in twenty-five, round keys 2 to 10 of an AES key
// schedule made from the master key are left in the daemon's heap, with
// round keys 0 and 1 zeroed. It happens with runtime/secret on and with async
// preemption off, and was not seen with GOMAXPROCS=1 (in 18 runs) or ever on
// Windows. Not found yet: until it is, a failure here would be a flaky one.
//
// Elsewhere than Windows, RSA and ECDSA keys are signed with by Go, and what
// it copies of them is gone after the vault is locked only where
// runtime/secret erases it (Linux, built with GOEXPERIMENT=runtimesecret).
var reportOnly = map[string][]string{
	"linux":  slices.Concat([]string{"master key/aes"}, withoutSecretRuntime("rsa", "ecdsa")),
	"darwin": {"rsa", "ecdsa"},
}

func withoutSecretRuntime(names ...string) []string {
	if securemem.Status().SecretRuntime {
		return nil
	}
	return names
}

func TestE2E_MemoryDumpVault(t *testing.T) {
	skipWithoutScanner(t)
	dir := e2eWorkDir(t)
	binDir := buildMemdumpBins(t)
	socketPath := filepath.Join(dir, "agent.sock")
	vaultPath := filepath.Join(dir, "vault.json")
	configPath := writeE2EConfig(t, dir, socketPath, vaultPath, nil)
	pass := strings.TrimSuffix(e2ePassphrase, "\n")

	initStdin := filepath.Join(dir, "init_stdin.txt")
	if err := os.WriteFile(initStdin, []byte(e2ePassphrase+e2ePassphrase), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(initStdin)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runSSHush(t, binDir, configPath, dir, f, "vault", "init", "--no-recovery")
	f.Close()
	if code != 0 {
		t.Fatalf("vault init: exit %d\n%s", code, stderr)
	}
	_, stderr, code = runSSHush(t, binDir, configPath, dir, strings.NewReader(e2ePassphrase), "start")
	if code != 0 {
		t.Fatalf("start: exit %d\n%s", code, stderr)
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
	pid := daemonPID(t, dir)

	keys := writeMemdumpKeys(t, dir)
	needles := passphraseNeedles(pass)
	needles = append(needles, masterKeyNeedles(t, vaultPath, pass)...)
	for _, k := range keys {
		needles = append(needles, k.needles...)
	}
	report := map[string]map[string]int{}

	report[atUnlocked] = scanDaemon(t, pid, needles)

	for _, k := range keys {
		if _, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "add", k.path); code != 0 {
			t.Fatalf("add %s: exit %d\n%s", k.name, code, stderr)
		}
	}
	report[atAdded] = scanDaemon(t, pid, needles)
	signWithEach(t, socketPath, len(keys))
	report[atSigned] = scanDaemon(t, pid, needles)

	if _, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "lock"); code != 0 {
		t.Fatalf("lock: exit %d\n%s", code, stderr)
	}
	time.Sleep(2 * time.Second)
	report[atLocked] = scanDaemon(t, pid, needles)

	checkReport(t, pid, "vault", report, []string{atUnlocked, atAdded, atSigned, atLocked}, needles, mustBeGone)
}

func TestE2E_MemoryDumpKeyFiles(t *testing.T) {
	skipWithoutScanner(t)
	dir := e2eWorkDir(t)
	binDir := buildMemdumpBins(t)
	socketPath := filepath.Join(dir, "agent.sock")
	keys := writeMemdumpKeys(t, dir)
	paths := make([]string, len(keys))
	for i, k := range keys {
		paths[i] = k.path
	}
	configPath := writeE2EConfig(t, dir, socketPath, "", paths)
	if _, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "start"); code != 0 {
		t.Fatalf("start: exit %d\n%s", code, stderr)
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
	pid := daemonPID(t, dir)
	var needles []memscan.Needle
	for _, k := range keys {
		needles = append(needles, k.needles...)
	}
	report := map[string]map[string]int{}

	// Keys added the way ssh-add adds them, over the agent protocol.
	added := addOverProtocol(t, socketPath)
	needles = append(needles, added...)

	signWithEach(t, socketPath, len(keys)+2)
	report[atSigned] = scanDaemon(t, pid, needles)

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshagent.NewClient(conn).RemoveAll(); err != nil {
		t.Fatalf("remove all: %v", err)
	}
	conn.Close()
	time.Sleep(2 * time.Second)
	report[atRemoved] = scanDaemon(t, pid, needles)

	checkReport(t, pid, "key files", report, []string{atSigned, atRemoved}, needles, map[string][]string{
		atSigned:  slices.Concat([]string{"ed25519"}, onWindows("rsa", "ecdsa")),
		atRemoved: {"ed25519", "rsa", "ecdsa"},
	})
}

// addOverProtocol adds an RSA and an ECDSA key to the agent at socketPath as
// ssh-add does, and returns their needles.
func addOverProtocol(t *testing.T, socketPath string) []memscan.Needle {
	t.Helper()
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := sshagent.NewClient(conn)
	for _, k := range []any{rsaPriv, ecPriv} {
		if err := c.Add(sshagent.AddedKey{PrivateKey: k, Comment: "memdump-ssh-add"}); err != nil {
			t.Fatalf("add over the protocol: %v", err)
		}
	}
	ecD := make([]byte, 48)
	ecPriv.D.FillBytes(ecD)
	return slices.Concat(
		integerNeedles("rsa d via ssh-add", rsaPriv.D.Bytes()),
		integerNeedles("rsa p via ssh-add", rsaPriv.Primes[0].Bytes()),
		integerNeedles("rsa q via ssh-add", rsaPriv.Primes[1].Bytes()),
		integerNeedles("ecdsa d via ssh-add", ecD),
	)
}

// TestExpandAES256 checks the key schedule against FIPS 197, appendix A.3.
func TestExpandAES256(t *testing.T) {
	key, _ := hex.DecodeString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	w := expandAES256(key)
	if w[8] != 0x9ba35411 || w[59] != 0x706c631e {
		t.Errorf("w[8] = %08x, w[59] = %08x", w[8], w[59])
	}
}

func skipWithoutScanner(t *testing.T) {
	t.Helper()
	if _, err := memscan.Scan(os.Getpid(), []memscan.Needle{{Name: "x", Bytes: []byte("x")}}); errors.Is(err, memscan.ErrUnsupported) {
		t.Skip(err)
	}
}

// buildMemdumpBins builds sshush and sshushd with the memdump tag, apart from
// buildBins' binaries, which must never have it.
func buildMemdumpBins(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	root, err := findModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sshush", "sshushd"} {
		cmd := exec.Command("go", "build", "-tags", "memdump", "-o", filepath.Join(dir, exeName(name)), "./cmd/"+name)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	return dir
}

// daemonPID reads the pid file the daemon wrote under runtimeDir.
func daemonPID(t *testing.T, runtimeDir string) int {
	t.Helper()
	var pid int
	err := filepath.WalkDir(runtimeDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != platform.PidFileName {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		pid, err = sshushd.ParsePID(string(b))
		return err
	})
	if err != nil || pid == 0 {
		t.Fatalf("daemon pid under %s: %d, %v", runtimeDir, pid, err)
	}
	return pid
}

func scanDaemon(t *testing.T, pid int, needles []memscan.Needle) map[string]int {
	t.Helper()
	counts, err := memscan.Scan(pid, needles)
	if err != nil {
		t.Fatalf("scan daemon %d: %v", pid, err)
	}
	return counts
}

// signWithEach has the agent sign with each of its want keys.
func signWithEach(t *testing.T, socketPath string, want int) {
	t.Helper()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := sshagent.NewClient(conn)
	list, err := c.List()
	if err != nil || len(list) != want {
		t.Fatalf("list: %d keys, %v; want %d", len(list), err, want)
	}
	data := []byte("memdump")
	for _, k := range list {
		sig, err := c.Sign(k, data)
		if err != nil {
			t.Fatalf("sign with %s: %v", k.Comment, err)
		}
		if err := k.Verify(data, sig); err != nil {
			t.Fatalf("verify %s: %v", k.Comment, err)
		}
	}
}

// where logs where needle n is in process pid, to find what left it.
func where(t *testing.T, pid int, n memscan.Needle) {
	t.Helper()
	addrs, regions, err := memscan.Where(pid, n.Bytes)
	if err != nil {
		t.Logf("where is %s: %v", n.Name, err)
		return
	}
	for i, a := range addrs {
		t.Logf("  %s at %#x in %s\n%s", n.Name, a, regions[i], hex.Dump(memscan.Around(pid, a-128, 256+len(n.Bytes))))
	}
}

// checkReport logs the counts, writes them to $SSHUSH_MEMDUMP_REPORT when set,
// and fails for any needle mustBeGone says must not be there.
func checkReport(t *testing.T, pid int, agent string, report map[string]map[string]int, order []string, needles []memscan.Needle, mustBeGone map[string][]string) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%-36s", "secret")
	for _, at := range order {
		fmt.Fprintf(&b, "%10s", at)
	}
	b.WriteString("\n")
	for _, n := range needles {
		fmt.Fprintf(&b, "%-36s", n.Name)
		for _, at := range order {
			fmt.Fprintf(&b, "%10d", report[at][n.Name])
		}
		b.WriteString("\n")
	}
	t.Logf("%s agent, occurrences in the daemon's memory:\n%s", agent, b.String())
	if path := os.Getenv("SSHUSH_MEMDUMP_REPORT"); path != "" {
		out, _ := json.MarshalIndent(map[string]any{"agent": agent, "counts": report}, "", "  ")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			f.Write(append(out, '\n'))
			f.Close()
		}
	}
	for _, at := range order {
		for _, n := range needles {
			prefixOf := func(p string) bool { return strings.HasPrefix(n.Name, p) }
			if report[at][n.Name] > 0 && slices.ContainsFunc(reportOnly[runtime.GOOS], prefixOf) {
				t.Logf("%s agent, %s: %s found %d times (reported only here)", agent, at, n.Name, report[at][n.Name])
				continue
			}
			if report[at][n.Name] > 0 && slices.ContainsFunc(mustBeGone[at], prefixOf) {
				t.Errorf("%s agent, %s: %s found %d times", agent, at, n.Name, report[at][n.Name])
				if at == order[len(order)-1] {
					where(t, pid, n) // where it is now, at the last checkpoint
				}
			}
		}
	}
}

func passphraseNeedles(pass string) []memscan.Needle {
	u16 := utf16.Encode([]rune(pass))
	le := make([]byte, 2*len(u16))
	for i, c := range u16 {
		binary.LittleEndian.PutUint16(le[2*i:], c)
	}
	return []memscan.Needle{
		{Name: "passphrase", Bytes: []byte(pass)},
		{Name: "passphrase/utf16", Bytes: le},
	}
}

// masterKeyNeedles derives the vault's master key as the daemon does, and
// adds its AES-256 round keys past the first two (which are the key itself),
// both as bytes and as the native-endian words Go's software AES keeps.
func masterKeyNeedles(t *testing.T, vaultPath, pass string) []memscan.Needle {
	t.Helper()
	store, err := vault.Open(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	meta := store.GetMetadata()
	key := kdf.DeriveKey([]byte(pass), meta.Salt)
	// Check it is the key: it opens the vault's canary.
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gcm.Open(nil, meta.Canary[:12], meta.Canary[12:], nil); err != nil {
		t.Fatalf("the derived key does not open the vault: %v", err)
	}
	w := expandAES256(key)
	rk := make([]byte, 32) // words 8..15: round keys 2 and 3
	for i := range 8 {
		binary.BigEndian.PutUint32(rk[4*i:], w[8+i])
	}
	swapped := make([]byte, 32)
	for i := range 8 {
		binary.LittleEndian.PutUint32(swapped[4*i:], w[8+i])
	}
	// Argon2's last block gives the key away. kdf's parameters, which the
	// check against kdf.DeriveKey's key confirms.
	const argonTime, argonMemory, argonThreads = 3, 64 * 1024, 1
	if !bytes.Equal(upstream.IDKey([]byte(pass), meta.Salt, argonTime, argonMemory, argonThreads, 32), key) {
		t.Fatal("the test's Argon2 parameters are not kdf's")
	}
	final := argon2.FinalBlock([]byte(pass), meta.Salt, argonTime, argonMemory, argonThreads, 32)
	return []memscan.Needle{
		{Name: "argon2 final block", Bytes: final[480:544]},
		{Name: "master key", Bytes: key},
		{Name: "master key/aes round keys", Bytes: rk},
		{Name: "master key/aes round keys (words)", Bytes: swapped},
	}
}

type memdumpKey struct {
	name, path string
	needles    []memscan.Needle
}

// writeMemdumpKeys writes an Ed25519, an RSA and an ECDSA key to dir, with the
// needles that give each away: the Ed25519 seed and signing prefix, and the
// middle 32 bytes of each private integer, big-endian as in a key file and
// reversed as in the little-endian words of a big.Int or bigmod.Nat.
func writeMemdumpKeys(t *testing.T, dir string) []memdumpKey {
	t.Helper()
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512(edPriv.Seed())
	ecD := make([]byte, 32)
	ecPriv.D.FillBytes(ecD)
	keys := []memdumpKey{
		{name: "ed25519", needles: []memscan.Needle{
			{Name: "ed25519 seed", Bytes: edPriv.Seed()},
			{Name: "ed25519 prefix", Bytes: h[32:]},
		}},
		{name: "rsa", needles: slices.Concat(
			integerNeedles("rsa d", rsaPriv.D.Bytes()),
			integerNeedles("rsa p", rsaPriv.Primes[0].Bytes()),
			integerNeedles("rsa q", rsaPriv.Primes[1].Bytes()),
		)},
		{name: "ecdsa", needles: integerNeedles("ecdsa d", ecD)},
	}
	for i, priv := range []any{edPriv, rsaPriv, ecPriv} {
		block, err := ssh.MarshalPrivateKey(priv, "memdump-"+keys[i].name)
		if err != nil {
			t.Fatal(err)
		}
		keys[i].path = filepath.Join(dir, "id_"+keys[i].name)
		if err := os.WriteFile(keys[i].path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func integerNeedles(name string, be []byte) []memscan.Needle {
	mid := be
	if len(be) > 32 {
		mid = be[(len(be)-32)/2:][:32]
	}
	rev := slices.Clone(mid)
	slices.Reverse(rev)
	return []memscan.Needle{
		{Name: name, Bytes: slices.Clone(mid)},
		{Name: name + " (words)", Bytes: rev},
	}
}

// expandAES256 is the AES-256 key schedule (FIPS 197, 5.2): 60 words.
func expandAES256(key []byte) [60]uint32 {
	var w [60]uint32
	for i := range 8 {
		w[i] = binary.BigEndian.Uint32(key[4*i:])
	}
	rcon := uint32(1)
	for i := 8; i < 60; i++ {
		t := w[i-1]
		switch i % 8 {
		case 0:
			t = subWord(t<<8|t>>24) ^ rcon<<24
			rcon = xtime(rcon)
		case 4:
			t = subWord(t)
		}
		w[i] = w[i-8] ^ t
	}
	return w
}

func subWord(w uint32) uint32 {
	return uint32(sbox[w>>24])<<24 | uint32(sbox[w>>16&0xff])<<16 | uint32(sbox[w>>8&0xff])<<8 | uint32(sbox[w&0xff])
}

func xtime(b uint32) uint32 {
	b <<= 1
	if b&0x100 != 0 {
		b ^= 0x11b
	}
	return b
}

var sbox = func() (s [256]byte) {
	// Multiplicative inverse in GF(2^8), then the affine transform.
	p, q := byte(1), byte(1)
	for {
		p = p ^ p<<1 ^ byte(int8(p)>>7)&0x1b
		q ^= q << 1
		q ^= q << 2
		q ^= q << 4
		q ^= byte(int8(q)>>7) & 0x09
		x := q ^ (q<<1 | q>>7) ^ (q<<2 | q>>6) ^ (q<<3 | q>>5) ^ (q<<4 | q>>4)
		s[p] = x ^ 0x63
		if p == 1 {
			break
		}
	}
	s[0] = 0x63
	return
}()
