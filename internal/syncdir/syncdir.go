// Package syncdir tells whether a file is in a folder that a program syncs
// between PCs, and finds the copies such programs leave when two PCs wrote the
// file at once.
package syncdir

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// Provider names the program that syncs the folder path is in, or is "".
func Provider(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	// A folder that is a link to a synced one is synced too.
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		if name := known(filepath.Join(dir, filepath.Base(abs))); name != "" {
			return name
		}
	}
	if name := known(abs); name != "" {
		return name
	}
	if cloudAttributes(abs) || cloudAttributes(filepath.Dir(abs)) {
		return "a cloud folder"
	}
	return ""
}

func known(path string) string {
	for _, env := range []string{"OneDrive", "OneDriveCommercial", "OneDriveConsumer"} {
		if inside(path, os.Getenv(env)) {
			return "OneDrive"
		}
	}
	for _, dir := range dropboxFolders() {
		if inside(path, dir) {
			return "Dropbox"
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, f := range [][2]string{
			{"OneDrive", "OneDrive"}, {"Dropbox", "Dropbox"}, {"Google Drive", "Google Drive"}, {"My Drive", "Google Drive"},
			{"iCloudDrive", "iCloud Drive"}, {"Library/Mobile Documents", "iCloud Drive"}, {"Library/CloudStorage", "a cloud folder"},
		} {
			if inside(path, filepath.Join(home, filepath.FromSlash(f[0]))) {
				return f[1]
			}
		}
	}
	// Google Drive's own drive letter.
	rest := strings.TrimPrefix(path, filepath.VolumeName(path))
	if runtime.GOOS == "windows" && strings.HasPrefix(strings.ToLower(rest), `\my drive\`) {
		return "Google Drive"
	}
	return ""
}

// inside reports whether path is in dir.
func inside(path, dir string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}

// dropboxFolders is where Dropbox says its folders are.
func dropboxFolders() []string {
	var files []string
	for _, env := range []string{"APPDATA", "LOCALAPPDATA"} {
		if d := os.Getenv(env); d != "" {
			files = append(files, filepath.Join(d, "Dropbox", "info.json"))
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".dropbox", "info.json"))
	}
	var out []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var accounts map[string]struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(data, &accounts) != nil {
			continue
		}
		for _, a := range accounts {
			if filepath.IsAbs(a.Path) {
				out = append(out, a.Path)
			}
		}
	}
	return out
}

// backup matches the names the tray gives backups, vault-20260131.json, which
// are no conflict copies.
var backup = regexp.MustCompile(`^-\d{8}$`)

// ConflictCopies finds the files beside path that are named as sync programs
// name the copy of a file that another PC wrote: "vault-PCNAME.json",
// "vault (1).json", "vault (PC's conflicted copy 2026-01-31).json". What is in
// them is for the caller to look at.
func ConflictCopies(path string) []string {
	ext := filepath.Ext(path)
	stem := strings.TrimSuffix(filepath.Base(path), ext)
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.EqualFold(filepath.Ext(name), ext) || name == filepath.Base(path) {
			continue
		}
		rest, ok := strings.CutPrefix(strings.TrimSuffix(name, filepath.Ext(name)), stem)
		if !ok || backup.MatchString(rest) {
			continue
		}
		if strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, " (") && strings.HasSuffix(rest, ")") {
			out = append(out, filepath.Join(filepath.Dir(path), name))
		}
	}
	slices.Sort(out)
	return out
}
