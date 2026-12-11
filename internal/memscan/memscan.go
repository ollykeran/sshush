// Package memscan reads another process's memory and counts where given byte
// strings appear in it. It is for the memory dump test (test/e2e, tag
// memdump), which checks that secrets do not outlive their use; nothing that
// ships uses it.
package memscan

import (
	"bytes"
	"errors"
	"fmt"
)

// ErrUnsupported is Scan's error where there is no way yet to read another
// process's memory.
var ErrUnsupported = errors.New("memscan: not supported on this platform")

// Needle is a secret to look for, by name.
type Needle struct {
	Name  string
	Bytes []byte
}

// Scan counts each needle's occurrences in the readable memory of process pid.
// Every needle is in the result, 0 for none found. Memory that cannot be read
// (guard pages, regions freed while scanning) is skipped.
func Scan(pid int, needles []Needle) (map[string]int, error) {
	longest := 0
	for _, n := range needles {
		if len(n.Bytes) == 0 {
			return nil, fmt.Errorf("memscan: needle %q is empty", n.Name)
		}
		longest = max(longest, len(n.Bytes))
	}
	counts := make(map[string]int, len(needles))
	for _, n := range needles {
		counts[n.Name] = 0
	}
	err := regions(pid, func(read func(off uint64, buf []byte) (int, error), start, size uint64) {
		scanRegion(read, start, size, longest, needles, counts)
	})
	return counts, err
}

// chunk is how much of a region is read at once.
const chunk = 4 << 20

// scanRegion counts needles in [start, start+size), reading it in chunks that
// overlap by longest-1 bytes so nothing across a boundary is missed or counted
// twice.
func scanRegion(read func(uint64, []byte) (int, error), start, size uint64, longest int, needles []Needle, counts map[string]int) {
	buf := make([]byte, chunk+longest)
	overlap := uint64(longest - 1)
	for off := uint64(0); off < size; {
		n := min(uint64(len(buf)), size-off)
		got, err := read(start+off, buf[:n])
		if err != nil || got == 0 {
			return
		}
		data := buf[:got]
		for _, nd := range needles {
			counts[nd.Name] += countIn(data, nd.Bytes, off == 0, int(overlap))
		}
		// Scanning this process, buf now holds whatever it read, needles
		// included: cleared, so it is not found again where buf itself is.
		clear(data)
		if uint64(got) <= overlap || off+uint64(got) >= size {
			return
		}
		off += uint64(got) - overlap
	}
}

// countIn counts needle in data. After the first chunk, a match lying wholly
// in the first overlap bytes was counted with the chunk before.
func countIn(data, needle []byte, first bool, overlap int) int {
	n := 0
	for i := 0; ; {
		j := bytes.Index(data[i:], needle)
		if j < 0 {
			return n
		}
		at := i + j
		if first || at+len(needle) > overlap {
			n++
		}
		i = at + 1
	}
}
