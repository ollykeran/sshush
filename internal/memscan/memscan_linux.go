package memscan

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// regionsNamed calls f for each readable mapping of process pid, from
// /proc/pid/maps, reading through /proc/pid/mem. The process must let this one
// read it (ptrace access): same user, dumpable, and Yama's ptrace_scope
// satisfied, which memdump builds of the daemon see to.
func regionsNamed(pid int, f func(read func(uint64, []byte) (int, error), start, size uint64, name string)) error {
	maps, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return fmt.Errorf("memscan: %w", err)
	}
	defer maps.Close()
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return fmt.Errorf("memscan: %w", err)
	}
	defer mem.Close()
	read := func(addr uint64, buf []byte) (int, error) { return mem.ReadAt(buf, int64(addr)) }
	sc := bufio.NewScanner(maps)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "r") {
			continue
		}
		if len(fields) >= 6 && fields[5] == "[vvar]" {
			continue // reading it faults
		}
		lo, hi, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		f(read, start, end-start, sc.Text())
	}
	return sc.Err()
}
