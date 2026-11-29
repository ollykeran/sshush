package tray

// The Info window shows what there is to know about sshush here, for the user
// and for a bug report. infowin_windows.go draws it; package info says what.

// Main window items that came with it, apart from the others.
const (
	idMainInfo = 1300 + iota
	idMainFilterLabel
	idMainFilter
	idMainProfileLabel // only named, for screen readers
)

// Info window item IDs.
const (
	idInfoText = 820 + iota
	idInfoCopy
	idInfoDocs
	idInfoUpdate
)

// infoTemplate lays out the Info window. update names the newer release there
// is, or is "".
func infoTemplate(update string) []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	items := []dlgItem{
		{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: 8, cx: 360, cy: 10, id: idMessage, class: classStatic, text: "About sshush here"},
		{style: stop | esReadOnly | esMultiline | esAutoVScroll | wsVScroll, exStyle: wsExClientEdge, x: 10, y: 22, cx: 360, cy: 152, id: idInfoText, class: classEdit},
		{style: stop, x: 10, y: 182, cx: 84, cy: 15, id: idInfoCopy, class: classButton, text: "&Copy diagnostics"},
		{style: stop, x: 98, y: 182, cx: 74, cy: 15, id: idInfoDocs, class: classButton, text: "&Documentation"},
	}
	if update != "" {
		items = append(items, dlgItem{style: stop, x: 176, y: 182, cx: 110, cy: 15, id: idInfoUpdate, class: classButton, text: "&Update to " + update})
	}
	items = append(items, dlgItem{style: stop | bsDefPush, x: 290, y: 182, cx: 80, cy: 15, id: idCancel, class: classButton, text: "Close"})
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 380, 206, "sshush info", "Segoe UI", 9, items)
}
