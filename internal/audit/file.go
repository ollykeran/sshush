package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secfile"
)

// rotatingFile is the log file. At its size limit it becomes path.1, the old
// path.1 path.2 and so on. The server log's lumberjack is not used here: on
// Windows the file it starts after a rotation has its folder's access list,
// and this one must always be the user's alone.
type rotatingFile struct {
	path string
	max  int64
	keep int
	f    *os.File
	size int64
}

func openRotating(path string, max int64, keep int) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: max, keep: keep}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

// open opens the file to append to, creating it when it is not there, and
// makes sure it is private either way.
func (r *rotatingFile) open() error {
	if err := secfile.MkdirAll(filepath.Dir(r.path)); err != nil {
		return err
	}
	if err := secfile.WriteNewFile(r.path, nil); errors.Is(err, os.ErrExist) {
		if err := secfile.Restrict(r.path); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, info.Size()
	return nil
}

func (r *rotatingFile) append(e agent.Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if r.f != nil && r.size > 0 && r.size+int64(len(line)) > r.max {
		r.rotate()
	}
	if r.f == nil {
		if err := r.open(); err != nil {
			return err
		}
	}
	n, err := r.f.Write(line)
	r.size += int64(n)
	return err
}

// rotate closes the file and moves it aside. One that will not move, because
// something has it open on Windows, goes on being written to.
func (r *rotatingFile) rotate() {
	r.close()
	if r.keep < 1 {
		_ = os.Remove(r.path)
		return
	}
	_ = os.Remove(backup(r.path, r.keep))
	for i := r.keep - 1; i >= 1; i-- {
		_ = os.Rename(backup(r.path, i), backup(r.path, i+1))
	}
	_ = os.Rename(r.path, backup(r.path, 1))
}

func (r *rotatingFile) close() {
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
}

func backup(path string, i int) string { return fmt.Sprintf("%s.%d", path, i) }

// ReadFile calls each for every event in the log at path and the older files
// rotated from it, oldest first. Lines that are not events are passed over. A
// log that is not there at all is os.ErrNotExist.
func ReadFile(path string, each func(agent.Event)) error {
	oldest := 0
	for {
		if _, err := os.Stat(backup(path, oldest+1)); err != nil {
			break
		}
		oldest++
	}
	for i := oldest; i >= 1; i-- {
		if err := readOne(backup(path, i), each); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	err := readOne(path, each)
	if oldest > 0 && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func readOne(path string, each func(agent.Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		var e agent.Event
		if len(line) > 0 && json.Unmarshal(line, &e) == nil && e.Op != "" {
			each(e)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
