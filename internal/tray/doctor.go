package tray

import (
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/doctor"
)

// The Doctor window lists what doctor found, the worst first, and applies the
// selected finding's fix. What it says is worked out here, so it is tested on
// every OS; doctor_windows.go only draws it.

// Doctor window item IDs.
const (
	idDoctorList = 600 + iota
	idDoctorDetail
	idDoctorFix
	idDoctorAgain
)

// doctorTemplate lays out the Doctor window.
func doctorTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	items := []dlgItem{
		{style: stop | wsVScroll | wsBorder | lbsNotify | lbsNoIntegral, x: 10, y: 10, cx: 150, cy: 150, id: idDoctorList, class: classListBox},
		{style: stop | esReadOnly | esMultiline | esAutoVScroll | wsVScroll, exStyle: wsExClientEdge, x: 168, y: 10, cx: 202, cy: 150, id: idDoctorDetail, class: classEdit},
		{style: wsChild | wsVisible | ssNoPrefix | ssEndEllipsis, x: 10, y: 166, cx: 360, cy: 10, id: idMessage, class: classStatic},
		{style: stop, x: 10, y: 182, cx: 80, cy: 15, id: idDoctorAgain, class: classButton, text: "&Check again"},
		{style: stop, x: 206, y: 182, cx: 80, cy: 15, id: idDoctorFix, class: classButton, text: "&Fix…"},
		{style: stop | bsDefPush, x: 290, y: 182, cx: 80, cy: 15, id: idCancel, class: classButton, text: "Close"},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 380, 206, "sshush doctor", "Segoe UI", 9, items)
}

var doctorMarks = map[doctor.Status]string{doctor.Fail: "✗", doctor.Warn: "!", doctor.OK: "✓", doctor.Skip: "–"}

// doctorRows is the list's text.
func doctorRows(r doctor.Report) []string {
	var rows []string
	for _, f := range r {
		rows = append(rows, doctorMarks[f.Status]+"  "+f.Title)
	}
	return rows
}

// doctorDetail is what the window says of one finding.
func doctorDetail(f doctor.Finding) string {
	text := f.Title + "\r\n\r\n" + upperFirstRune(f.Detail) + "."
	if f.Fix != nil {
		text += "\r\n\r\nWhat can be done:\r\n" + fixText(f.Fix) + "."
	}
	return text
}

// fixText says what a fix does, and that Windows will ask.
func fixText(f *doctor.Fix) string {
	if f.NeedsAdmin {
		return f.Describe + " (Windows asks for an administrator)"
	}
	return f.Describe
}

func upperFirstRune(s string) string {
	for i, r := range s {
		return strings.ToUpper(string(r)) + s[i+len(string(r)):]
	}
	return s
}

// doctorSummary is the line under the list.
func doctorSummary(r doctor.Report) string {
	fails, warns := r.Count(doctor.Fail), r.Count(doctor.Warn)
	if fails == 0 && warns == 0 {
		return "Nothing is in sshush's way."
	}
	return fmt.Sprintf("%s in the way, %s worth a look.", plural(fails, "problem"), plural(warns, "thing"))
}

// problems is what the badge on the tray's icon stands for: how many of
// doctor's checks fail, and how much of what the audit found is bad.
type problems struct{ doctor, audit int }

// problemTooltip adds to the tray's tooltip what the badge stands for.
func problemTooltip(tooltip string, p problems) string {
	if p.doctor > 0 {
		tooltip += " – doctor found " + plural(p.doctor, "problem")
	}
	if p.audit > 0 {
		tooltip += " – the audit found " + plural(p.audit, "problem")
	}
	return tooltip
}
