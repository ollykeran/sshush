//go:build memdump

package argon2

import (
	"encoding/binary"
)

// FinalBlock is the last block of an Argon2id derivation, which gives the key
// away: for the memory dump test (tag memdump) to look for. It is not in
// release builds.
func FinalBlock(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	h0 := initHash(password, salt, nil, nil, time, memory, uint32(threads), keyLen, argon2id)
	memory = memory / (syncPoints * uint32(threads)) * (syncPoints * uint32(threads))
	if memory < 2*syncPoints*uint32(threads) {
		memory = 2 * syncPoints * uint32(threads)
	}
	B := make([]block, memory)
	initBlocks(B, &h0, memory, uint32(threads))
	processBlocks(B, time, memory, uint32(threads), argon2id)
	out := make([]byte, blockLength*8)
	for i, v := range B[memory-1] {
		binary.LittleEndian.PutUint64(out[i*8:], v)
	}
	return out
}
