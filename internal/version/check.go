package version

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

var LatestReleaseURL = "https://api.github.com/repos/ollykeran/sshush/releases/latest"

type githubRelease struct {
	TagName string `json:"tag_name"`
}

// userAgent is all the check says of itself. It names no version, system or
// user.
const userAgent = "sshush"

// maxReleaseBody is more than the description of a release takes.
const maxReleaseBody = 4 << 20

// Latest asks GitHub for the version of the latest release, without its v.
func Latest(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", LatestReleaseURL, nil)
	if err != nil {
		return "", fmt.Errorf("version: create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("version: fetch latest: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("version: fetch latest: HTTP %d", resp.StatusCode)
	}
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseBody)).Decode(&rel); err != nil {
		return "", fmt.Errorf("version: decode response: %w", err)
	}
	// It is shown to people: it may be no more than a version.
	if !releaseTag.MatchString(rel.TagName) {
		return "", errors.New("version: the latest release has no version for a name")
	}
	return strings.TrimPrefix(rel.TagName, "v"), nil
}

var releaseTag = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.-]{1,32})?$`)

// Newer reports whether version latest is newer than this program, which a
// development build cannot tell.
func Newer(latest string) bool {
	return Version != "dev" && compareSemver(Version, latest) < 0
}

// Older reports whether version v is older than this program. A development
// build, or a v that is no version, cannot tell.
func Older(v string) bool {
	return Version != "dev" && semverCore(v) != "" && compareSemver(v, Version) < 0
}

// CheckLatest asks GitHub whether there is a newer release, and returns what to
// tell the user, or "" when there is none.
func CheckLatest() (string, error) {
	if Version == "dev" {
		return "", nil
	}
	latest, err := Latest(context.Background())
	if err != nil || !Newer(latest) {
		return "", err
	}
	return fmt.Sprintf(
		"New version available: v%s (current: %s) — run `go install github.com/ollykeran/sshush/cmd/sshush@latest` to upgrade",
		latest, Version,
	), nil
}

// semverCore is v without its pre-release and build metadata.
func semverCore(v string) string { return v[:len(v)-len(strings.TrimLeft(v, "0123456789."))] }

func compareSemver(a, b string) int {
	a, b = semverCore(a), semverCore(b)

	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")

	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}

	for i := 0; i < maxLen; i++ {
		var av, bv int
		if i < len(aParts) {
			av, _ = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bv, _ = strconv.Atoi(bParts[i])
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// ErrChecksumMismatch means this is not the binary, or not built from the
// source, that was published.
var ErrChecksumMismatch = errors.New("checksum mismatch")

// ChecksumResult is what VerifyBinaryChecksum found. Verified is true when a check
// ran and passed; Message says what was checked, or why nothing was.
type ChecksumResult struct {
	Verified bool
	Message  string
}

// SumDBLookupURL is the Go checksum database's lookup endpoint; a module path and
// version, as path@version, are appended to it.
var SumDBLookupURL = "https://sum.golang.org/lookup/"

// VerifyBinaryChecksum checks the running binary against what was published for
// its version.
//
// A release build is compared byte for byte with its SHA-256 in the GitHub
// release's checksums.txt. Those are of the files as published, so whether the
// files are signed makes no difference, as long as they are signed before they
// are hashed. A go install build cannot be: the go command compiled it locally, with
// different settings, so its bytes never match. Instead the module source hash Go
// embedded in it is compared with the Go checksum database, which the go command
// checks downloaded modules against by default. That proves the binary was built
// from the published source for its version, not that its bytes are untouched. A
// development build, or one built from a checkout, is not checked.
func VerifyBinaryChecksum() (ChecksumResult, error) {
	switch {
	case Version == "dev":
		return ChecksumResult{Message: "not checked: development build"}, nil
	case fromBuildInfo && module.Sum == "":
		return ChecksumResult{Message: "not checked: built from source, not a release"}, nil
	case fromBuildInfo:
		return verifyModuleSum(module)
	}

	binPath, err := os.Executable()
	if err != nil {
		return ChecksumResult{}, fmt.Errorf("version: get executable path: %w", err)
	}
	platformKey := platformKeyFor(binPath)

	url := fmt.Sprintf(ReleaseChecksumsURL, Version)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return ChecksumResult{}, fmt.Errorf("version: fetch checksums: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ChecksumResult{}, fmt.Errorf("version: no checksums published for v%s", Version)
	}
	if resp.StatusCode != http.StatusOK {
		return ChecksumResult{}, fmt.Errorf("version: fetch checksums: HTTP %d", resp.StatusCode)
	}

	hash, err := checksumFor(resp.Body, platformKey)
	if err != nil {
		return ChecksumResult{}, fmt.Errorf("version: %w for v%s", err, Version)
	}
	if _, err := verifyChecksum(binPath, strings.NewReader(hash)); err != nil {
		return ChecksumResult{}, err
	}
	return ChecksumResult{Verified: true, Message: "binary checksum verified"}, nil
}

// ReleaseChecksumsURL is where a release's checksums.txt is published; the
// version, without its leading v, fills the %s.
var ReleaseChecksumsURL = "https://github.com/ollykeran/sshush/releases/download/v%s/checksums.txt"

// checksumFor finds name's hash in a checksums.txt, written by sha256sum: one
// "hash  name" line per file, the name prefixed with * in binary mode.
func checksumFor(r io.Reader, name string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<16))
	if err != nil {
		return "", fmt.Errorf("read checksums: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("no checksum published for %s", name)
}

// verifyModuleSum looks m up in the Go checksum database and compares the h1:
// source hash recorded there with the one embedded in the binary.
func verifyModuleSum(m debug.Module) (ChecksumResult, error) {
	url := SumDBLookupURL + escapeModulePath(m.Path) + "@" + m.Version
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return ChecksumResult{}, fmt.Errorf("version: look up %s@%s: %w", m.Path, m.Version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ChecksumResult{}, fmt.Errorf("version: look up %s@%s: HTTP %d", m.Path, m.Version, resp.StatusCode)
	}

	recorded, err := moduleSumFromLookup(resp.Body, m.Path, m.Version)
	if err != nil {
		return ChecksumResult{}, err
	}
	if recorded != m.Sum {
		return ChecksumResult{}, fmt.Errorf("version: %w: module source for %s does not match sum.golang.org", ErrChecksumMismatch, m.Version)
	}
	return ChecksumResult{Verified: true, Message: "built with go install: source matches sum.golang.org"}, nil
}

// moduleSumFromLookup finds the source hash for path@version in a checksum
// database lookup response, whose record lines read "path version h1:hash". The
// go.mod line, "path version/go.mod h1:hash", is a different record and is skipped.
func moduleSumFromLookup(r io.Reader, path, version string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<16))
	if err != nil {
		return "", fmt.Errorf("version: read checksum database lookup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == path && f[1] == version && strings.HasPrefix(f[2], "h1:") {
			return f[2], nil
		}
	}
	return "", fmt.Errorf("version: no checksum database record for %s@%s", path, version)
}

// escapeModulePath applies the go command's case encoding for module paths in
// URLs: each upper-case letter becomes "!" followed by its lower-case form.
func escapeModulePath(path string) string {
	var b strings.Builder
	for _, r := range path {
		if 'A' <= r && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// platformKeyFor names the binary at binPath in a release's checksums.txt:
// "sshush-linux-amd64", and likewise "sshush-windows-amd64" for sshush.exe.
func platformKeyFor(binPath string) string {
	name := strings.TrimSuffix(filepath.Base(binPath), ".exe")
	return fmt.Sprintf("%s-%s-%s", name, runtime.GOOS, runtime.GOARCH)
}

func verifyChecksum(binPath string, r io.Reader) (string, error) {
	localHash, err := fileSHA256(binPath)
	if err != nil {
		return "", fmt.Errorf("version: compute hash: %w", err)
	}

	remoteHash, err := readHash(r)
	if err != nil {
		return "", fmt.Errorf("version: read checksum: %w", err)
	}

	if localHash == remoteHash {
		return "", nil
	}
	platformKey := platformKeyFor(binPath)
	return "", fmt.Errorf("version: %w for %s", ErrChecksumMismatch, platformKey)
}

func readHash(r io.Reader) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
