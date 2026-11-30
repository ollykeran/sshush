package transport

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
)

func parentLookup() func(uint32) uint32 { return parentPID }

func parentPID(pid uint32) uint32 {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// "pid (name) state ppid ...", where the name may hold anything.
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 2 {
		return 0
	}
	n, _ := strconv.ParseUint(string(fields[1]), 10, 32)
	return uint32(n)
}
