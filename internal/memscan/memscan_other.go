//go:build !windows && !linux

package memscan

func regionsNamed(int, func(func(uint64, []byte) (int, error), uint64, uint64, string)) error {
	return ErrUnsupported
}
