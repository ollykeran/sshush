package syncdir

import "golang.org/x/sys/windows"

// Attributes that only a program syncing the file sets.
const (
	attrRecallOnOpen = 0x00040000
	attrPinned       = 0x00080000
	attrUnpinned     = 0x00100000
	attrRecallOnData = 0x00400000
)

func cloudAttributes(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	a, err := windows.GetFileAttributes(p)
	return err == nil && a&(attrPinned|attrUnpinned|attrRecallOnOpen|attrRecallOnData) != 0
}
