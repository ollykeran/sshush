package tray

// The Connections page lists the hosts and saved sessions there are, each with
// where it was found, and opens the one chosen. connect.go works out what it
// lists and runs; connections_windows.go draws it.

// Connections page item IDs, and its tab's, apart from the other pages'.
const (
	idMainTabConnections = 1700 + iota
	idConnFilterLabel
	idConnFilter
	idConnRefresh
	idConnList
	idConnCaption
	idConnOpen
)

// connectionsPage holds every control on the Connections page.
var connectionsPage = func() map[uint16]bool {
	m := map[uint16]bool{}
	for id := uint16(idConnFilterLabel); id <= idConnOpen; id++ {
		m[id] = true
	}
	return m
}()

// connectionsCaption is the caption beside Connect, when nothing has been done.
const connectionsCaption = "Double-click a row, or select it and press Enter, to open it. " +
	"Windows rows use your ssh config, and WSL rows the distro's own."

// connectionsTemplate is the Connections page's controls, hidden until its tab
// is chosen, in reading order.
func connectionsTemplate(btn func(uint16, string) dlgItem, label func(uint16, uint32, string) dlgItem) []dlgItem {
	return []dlgItem{
		label(idConnFilterLabel, 0, "Filter"),
		{style: wsChild | wsTabStop | esAutoHScroll, exStyle: wsExClientEdge, id: idConnFilter, class: classEdit},
		btn(idConnRefresh, "Refresh"),
		{style: wsChild | wsTabStop | wsBorder | lvsReport | lvsSingleSel | lvsShowSelAlway | lvsNoSortHeader, id: idConnList, className: classListView, text: "Connections"},
		label(idConnCaption, 0, connectionsCaption),
		btn(idConnOpen, "Connect"),
	}
}

// connectionsLayout places the Connections page in body, as the Known hosts
// page is placed.
func connectionsLayout(out map[uint16]box, body box, m layoutMetrics) {
	s := func(v int) int { return scale(v, m.dpi) }
	gap, btnH := s(lyGap), s(lyButtonH)
	k := &cardKit{out: out, m: m}
	bw := k.nat(idConnRefresh, 90)
	out[idConnRefresh] = box{body.x + body.w - bw, body.y, bw, btnH}
	lw := k.nat(idConnFilterLabel, 44)
	out[idConnFilterLabel] = box{body.x, body.y + (btnH-s(lyLabelH))/2, lw, s(lyLabelH)}
	ex := body.x + lw + gap
	out[idConnFilter] = box{ex, body.y + (btnH-s(lyFieldH))/2, min(s(320), max(body.x+body.w-bw-gap-ex, 0)), s(lyFieldH)}
	footH := max(btnH, 2*s(lyLabelH))
	footY := body.y + body.h - footH
	ow := k.nat(idConnOpen, 90)
	out[idConnOpen] = box{body.x + body.w - ow, footY, ow, btnH}
	out[idConnCaption] = box{body.x, footY, max(body.w-ow-gap, 0), footH}
	listY := body.y + btnH + gap
	out[idConnList] = box{body.x, listY, body.w, max(footY-gap-listY, 0)}
}
