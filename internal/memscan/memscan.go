// Package memscan reads another process's memory and counts where given byte
// strings appear in it. It is for the memory dump test (test/e2e, tag
// memdump), which checks that secrets do not outlive their use; nothing that
// ships uses it.
package memscan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"unsafe"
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
	err := regionsNamed(pid, func(read func(off uint64, buf []byte) (int, error), start, size uint64, _ string) {
		scanRegion(ownRead(pid, read), start, size, longest, needles, counts)
	})
	return counts, err
}

// Where returns the addresses at which needle is found in process pid's
// memory, and for each the region it is in, as the system describes it (on
// Linux the line of /proc/pid/maps), for a test to say where a secret was left.
func Where(pid int, needle []byte) (addrs []uint64, regionsOf []string, err error) {
	err = regionsNamed(pid, func(read func(uint64, []byte) (int, error), start, size uint64, name string) {
		var at []uint64
		scanRegionAt(ownRead(pid, read), start, size, len(needle), needle, &at)
		for _, a := range at {
			addrs = append(addrs, a)
			regionsOf = append(regionsOf, name)
		}
	})
	return addrs, regionsOf, err
}

// Around returns the n bytes of process pid's memory that start at addr, or
// fewer where they cannot all be read: to look at what a secret was found in.
func Around(pid int, addr uint64, n int) []byte {
	var out []byte
	_ = regionsNamed(pid, func(read func(uint64, []byte) (int, error), start, size uint64, _ string) {
		if out != nil || addr < start || addr >= start+size {
			return
		}
		buf := make([]byte, min(uint64(n), start+size-addr))
		if got, err := read(addr, buf); err == nil {
			out = buf[:got]
		}
	})
	return out
}

// ownRead is read, but where pid is this process, the bytes of buf's own
// memory are zeroed in what it reads into buf: they are whatever an earlier
// read put there (a needle, say), not what the process holds.
func ownRead(pid int, read func(uint64, []byte) (int, error)) func(uint64, []byte) (int, error) {
	if pid != os.Getpid() {
		return read
	}
	return func(addr uint64, buf []byte) (int, error) {
		n, err := read(addr, buf)
		if n <= 0 {
			return n, err
		}
		lo := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(buf))))
		hi := lo + uint64(cap(buf))
		from, to := max(addr, lo), min(addr+uint64(n), hi)
		if from < to {
			clear(buf[from-addr : to-addr])
		}
		return n, err
	}
}

// scanRegionAt is scanRegion for one needle, recording the addresses.
func scanRegionAt(read func(uint64, []byte) (int, error), start, size uint64, longest int, needle []byte, at *[]uint64) {
	buf := make([]byte, chunk+longest)
	overlap := uint64(longest - 1)
	for off := uint64(0); off < size; {
		n := min(uint64(len(buf)), size-off)
		got, err := read(start+off, buf[:n])
		if err != nil || got == 0 {
			return
		}
		data := buf[:got]
		for i := 0; ; {
			j := bytes.Index(data[i:], needle)
			if j < 0 {
				break
			}
			if p := i + j; off == 0 || p+len(needle) > int(overlap) {
				*at = append(*at, start+off+uint64(p))
			}
			i += j + 1
		}
		clear(data)
		if uint64(got) <= overlap || off+uint64(got) >= size {
			return
		}
		off += uint64(got) - overlap
	}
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
