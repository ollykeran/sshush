//go:build !windows && !linux

package memscan

func regions(int, func(func(uint64, []byte) (int, error), uint64, uint64)) error {
	return ErrUnsupported
}
