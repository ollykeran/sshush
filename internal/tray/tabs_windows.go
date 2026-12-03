package tray

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// The page tabs are radio buttons, custom-drawn as Windows 11's own top
// navigation is (Settings, Edge, the Store): a plain label, the page shown
// in the normal text colour with a bar in the accent colour under it, the
// others in the secondary colour, and a line under them all. Windows' tab
// control would look like tabs too, but takes no dark theme.

var (
	procFillRect      = user32.NewProc("FillRect")
	procDrawFocusRect = user32.NewProc("DrawFocusRect")
	procDwmGetColor   = dwmapi.NewProc("DwmGetColorizationColor")
)

const (
	wmQueryUIState = 0x0129
	uisHideFocus   = 0x1
	uisHideAccel   = 0x2
	dtHidePrefix   = 0x00100000
	colorHighlight = 13
	colorBtnText   = 18
	tabBarPixels   = 3 // the selected tab's bar, at 96 DPI
	tabBarInsetPx  = 6 // how far the bar stops short of the label's ends
)

// tabPage is the page a tab button shows, or -1 when id is not a tab.
func tabPage(id uint16) int {
	switch id {
	case idMainTabKeys:
		return pageKeys
	case idMainTabVault:
		return pageVault
	case idMainTabActivity:
		return pageActivity
	case idMainTabHosts:
		return pageHosts
	case idMainTabConnections:
		return pageConnections
	case idMainTabSettings:
		return pageSettings
	}
	return -1
}

// keyViewOf is the view of the details pane a tab button shows, or -1.
func keyViewOf(id uint16) int {
	switch id {
	case idKeyTabDetails:
		return viewDetails
	case idKeyTabData:
		return viewData
	}
	return -1
}

// isTab reports whether id is drawn as a tab.
func isTab(id uint16) bool { return tabPage(id) >= 0 || keyViewOf(id) >= 0 }

// chosen reports whether the tab id's page or view is the one shown.
func (w *mainWindow) chosen(id uint16) bool {
	if view := keyViewOf(id); view >= 0 {
		return view == w.keyView
	}
	return tabPage(id) == w.page
}

// accentColor is the user's Windows accent colour, made lighter in the dark
// theme so the bar stands out as Windows' own does.
func accentColor(dark bool) colorRef {
	var argb uint32
	var opaque int32
	c := sysColor(colorHighlight)
	if highContrast() {
		return c
	}
	if r, _, _ := procDwmGetColor.Call(uintptr(unsafe.Pointer(&argb)), uintptr(unsafe.Pointer(&opaque))); r == 0 {
		c = rgb(uint8(argb>>16), uint8(argb>>8), uint8(argb))
	}
	if dark {
		mix := func(v uint32) uint8 { return uint8((v + 2*0xFF) / 3) }
		c = rgb(mix(uint32(c)&0xFF), mix(uint32(c)>>8&0xFF), mix(uint32(c)>>16&0xFF))
	}
	return c
}

// drawTab draws the tab whose NM_CUSTOMDRAW lParam is, in place of Windows.
func (w *mainWindow) drawTab(lParam uintptr) uintptr {
	// Its NMCUSTOMDRAW is the start of a list's.
	cd := *(**nmLVCustomDraw)(unsafe.Pointer(&lParam))
	if cd.drawStage != cddsPrePaint || w.ui == nil {
		return setMsgResult(w.hwnd, cdrfDoDefault)
	}
	hwnd := control(w.hwnd, int(cd.hdr.idFrom))
	dark, selected := darkNow(), w.chosen(uint16(cd.hdr.idFrom))
	hdc, rc := cd.hdc, cd.rc
	ui, _, _ := procSendMessageW.Call(hwnd, wmQueryUIState, 0, 0)

	// The window's background, as a label's.
	bg := ctlColorText(wmCtlColorStatic, hdc, 0)
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), bg)

	text := windowText(hwnd)
	p, _ := windows.UTF16FromString(text)
	font, _, _ := procSendMessageW.Call(hwnd, wmGetFont, 0, 0)
	old, _, _ := procSelectObject.Call(hdc, font)
	defer procSelectObject.Call(hdc, old)
	color := themeColor(secondaryText, colorBtnText)
	// One pointed at is as the one shown is; one held down goes back to grey.
	if selected || cd.itemState&cdisHot != 0 && cd.itemState&cdisSelected == 0 {
		color = sysColor(colorBtnText)
		if dark {
			color = darkText
		}
	}
	procSetTextColor.Call(hdc, uintptr(color))
	procSetBkMode.Call(hdc, bkTransparent)
	flags := uintptr(dtCenter | dtVCenter | dtSingleLine)
	if ui&uisHideAccel != 0 {
		flags |= dtHidePrefix // Windows hides the access keys until Alt is pressed
	}
	label := rc
	label[3] -= int32(scale(tabBarPixels, w.ui.dpi)) // the bar's room
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&p[0])), ^uintptr(0), uintptr(unsafe.Pointer(&label)), flags)

	if selected {
		inset := int32(scale(tabBarInsetPx, w.ui.dpi))
		bar := [4]int32{rc[0] + inset, rc[3] - int32(scale(tabBarPixels, w.ui.dpi)), rc[2] - inset, rc[3]}
		brush, _, _ := procCreateSolidBrush.Call(uintptr(accentColor(dark)))
		procFillRect.Call(hdc, uintptr(unsafe.Pointer(&bar)), brush)
		procDeleteObject.Call(brush)
	}
	if cd.itemState&cdisFocus != 0 && ui&uisHideFocus == 0 {
		procSetTextColor.Call(hdc, uintptr(color)) // what the rectangle is drawn with
		focus := rc
		focus[0], focus[1], focus[2], focus[3] = focus[0]+2, focus[1]+2, focus[2]-2, focus[3]-2
		procDrawFocusRect.Call(hdc, uintptr(unsafe.Pointer(&focus)))
	}
	return setMsgResult(w.hwnd, cdrfSkipDefault)
}

// The line under the tabs' brushes, made when first drawn, on the window's
// thread.
var lightDivider, darkDivider uintptr

// tabDividerBrush is the brush for the line under the tabs: Windows' own
// divider colour for the theme.
func tabDividerBrush() uintptr {
	if highContrast() {
		brush, _, _ := procGetSysColorBrush.Call(colorBtnText)
		return brush
	}
	if darkNow() {
		if darkDivider == 0 {
			darkDivider, _, _ = procCreateSolidBrush.Call(uintptr(pick(divider, true)))
		}
		return darkDivider
	}
	if lightDivider == 0 {
		lightDivider, _, _ = procCreateSolidBrush.Call(uintptr(pick(divider, false)))
	}
	return lightDivider
}
