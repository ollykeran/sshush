package tray

import (
	"strings"

	"github.com/ollykeran/sshush/internal/doctor"
)

// The setup wizard moves a user over from the agent they had: which that was,
// its keys, what has to change for ssh to use this one, WSL, security, and a
// test. Every step can be skipped, and nothing is done but by a button that
// says so. Its pages and what they offer are worked out here, so they are
// tested on every OS; wizard_windows.go draws them and does the work.

// Wizard item IDs. Each page's own controls are in wizardPages.
const (
	idWizTitle = 700 + iota
	idWizBody
	idWizStatus
	idWizBack
	idWizNext
	// Where are you coming from?
	idWizFromService
	idWizFromPageant
	idWizFrom1Password
	idWizFromKeePassXC
	idWizFromGitBash
	// Keys.
	idWizToVault
	idWizToFiles
	idWizKeysNote
	idWizImport
	// Make it the default.
	idWizStopService
	idWizTakePageant
	idWizGitSSH
	idWizProfile
	idWizApply
	// WSL.
	idWizDistros
	idWizSetUpDistro
	// Security.
	idWizAskLabel
	idWizAsk
	idWizLockSession
	idWizLockSleep
	idWizIdleLabel
	idWizIdle
	idWizHello
	idWizUpdates
	// Test.
	idWizTest
	idWizGitHub
	idWizTestOut
)

// The wizard's pages.
const (
	wizFrom = iota
	wizKeys
	wizDefault
	wizWSL
	wizSecurity
	wizTest
)

// wizardPage is one page: its heading, what it says, and its controls.
type wizardPage struct {
	title, body string
	controls    []uint16
}

var wizardPages = []wizardPage{
	wizFrom: {"Where are you coming from?",
		"sshush looked for what you use now. Tick what applies: it decides what the next pages offer.",
		[]uint16{idWizFromService, idWizFromPageant, idWizFrom1Password, idWizFromKeePassXC, idWizFromGitBash}},
	wizKeys: {"Your keys",
		"A vault keeps your keys encrypted in one file, under one passphrase. Key files stay where they are, and are loaded when the agent starts.",
		[]uint16{idWizToVault, idWizToFiles, idWizKeysNote, idWizImport}},
	wizDefault: {"Make sshush the default",
		"What else has to change for ssh and Git to use sshush. Only what is ticked is done, when you click Apply.",
		[]uint16{idWizStopService, idWizTakePageant, idWizGitSSH, idWizProfile, idWizApply}},
	wizWSL: {"WSL",
		"A distro can use the agent on Windows, with the same keys and the same unlock. Setting one up starts it. If sshush is not installed there, it is given a small relay, and shows you the lines it adds to your shell's startup file first.",
		[]uint16{idWizDistros, idWizSetUpDistro}},
	wizSecurity: {"Security",
		"These are saved when you click Next. You can change them later on the Vault and Activity tabs.",
		[]uint16{idWizAskLabel, idWizAsk, idWizLockSession, idWizLockSleep, idWizIdleLabel, idWizIdle, idWizHello, idWizUpdates}},
	wizTest: {"Test it",
		"The test signs with a key, and logs in over SSH to a temporary server on this PC. Trying GitHub connects to github.com, in a window of its own.",
		[]uint16{idWizTest, idWizGitHub, idWizTestOut}},
}

// wizardTemplate lays out the wizard: every page's controls in the one place,
// hidden until their page is shown.
func wizardTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	const hidden = wsChild | wsTabStop
	check := func(id uint16, y int16, text string) dlgItem {
		return dlgItem{style: hidden | bsAutoCheckbox, x: 20, y: y, cx: 320, cy: 12, id: id, class: classButton, text: text}
	}
	label := func(id uint16, x, y, cx, cy int16, text string) dlgItem {
		return dlgItem{style: wsChild | ssNoPrefix, x: x, y: y, cx: cx, cy: cy, id: id, class: classStatic, text: text}
	}
	btn := func(id uint16, x, y, cx int16, text string) dlgItem {
		return dlgItem{style: hidden, x: x, y: y, cx: cx, cy: 15, id: id, class: classButton, text: text}
	}
	combo := func(id uint16, y int16) dlgItem {
		return dlgItem{style: hidden | wsVScroll | cbsDropDownList, x: 150, y: y, cx: 120, cy: 100, id: id, class: classComboBox}
	}
	items := []dlgItem{
		{style: wsChild | wsVisible | ssNoPrefix, x: 14, y: 10, cx: 332, cy: 14, id: idWizTitle, class: classStatic},
		{style: wsChild | wsVisible | ssNoPrefix, x: 14, y: 28, cx: 332, cy: 28, id: idWizBody, class: classStatic},

		check(idWizFromService, 64, "Windows' own ssh-agent service"),
		check(idWizFromPageant, 80, "Pageant / PuTTY"),
		check(idWizFrom1Password, 96, "1Password"),
		check(idWizFromKeePassXC, 112, "KeePassXC"),
		check(idWizFromGitBash, 128, "Only Git Bash, with key files"),

		{style: hidden | wsGroup | bsAutoRadio, x: 20, y: 64, cx: 320, cy: 12, id: idWizToVault, class: classButton, text: "Keep them in a &vault (recommended)"},
		{style: hidden | bsAutoRadio, x: 20, y: 80, cx: 320, cy: 12, id: idWizToFiles, class: classButton, text: "Use key &files"},
		label(idWizKeysNote, 20, 100, 320, 52, ""),
		{style: hidden | wsGroup, x: 20, y: 156, cx: 110, cy: 15, id: idWizImport, class: classButton, text: "&Import keys…"},

		check(idWizStopService, 64, "Stop and disable Windows' ssh-agent service (Windows asks for an administrator)"),
		check(idWizTakePageant, 80, "Answer as Pageant, closing the program that does now"),
		check(idWizGitSSH, 96, "Have Git use Windows' OpenSSH (core.sshCommand)"),
		check(idWizProfile, 112, "Start sshush in new PowerShell windows (a line in your profile)"),
		btn(idWizApply, 20, 156, 80, "&Apply"),

		{style: hidden | wsVScroll | wsBorder | lbsNotify | lbsNoIntegral, x: 20, y: 64, cx: 200, cy: 84, id: idWizDistros, class: classListBox},
		btn(idWizSetUpDistro, 20, 156, 80, "&Set up"),

		label(idWizAskLabel, 20, 66, 126, 10, "Ask before a key is used"),
		combo(idWizAsk, 64),
		check(idWizLockSession, 84, "Lock when Windows locks"),
		check(idWizLockSleep, 100, "Lock when the PC sleeps"),
		label(idWizIdleLabel, 20, 120, 126, 10, "Lock after no input"),
		combo(idWizIdle, 118),
		btn(idWizHello, 20, 142, 140, "Unlock with Windows &Hello…"),
		check(idWizUpdates, 162, "Check for &updates once a day (asks github.com, and sends nothing about you)"),

		btn(idWizTest, 20, 60, 80, "&Run the test"),
		btn(idWizGitHub, 106, 60, 80, "Try &GitHub…"),
		{style: hidden | esReadOnly | esMultiline | esAutoVScroll | wsVScroll, exStyle: wsExClientEdge, x: 20, y: 82, cx: 320, cy: 92, id: idWizTestOut, class: classEdit},

		{style: wsChild | wsVisible | ssNoPrefix, x: 14, y: 180, cx: 332, cy: 18, id: idWizStatus, class: classStatic},
		{style: stop | wsGroup, x: 168, y: 204, cx: 56, cy: 15, id: idWizBack, class: classButton, text: "< &Back"},
		{style: stop | bsDefPush, x: 228, y: 204, cx: 56, cy: 15, id: idWizNext, class: classButton, text: "&Next >"},
		{style: stop, x: 290, y: 204, cx: 56, cy: 15, id: idCancel, class: classButton, text: "Close"},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 360, 226, "Set up sshush", "Segoe UI", 9, items)
}

const bsAutoRadio = 0x0009

// wizardSources are the agents the wizard knows how to come from.
type wizardSources struct {
	Service, Pageant, OnePassword, KeePassXC, GitBash bool
}

// wizardFacts are what was found on the PC.
type wizardFacts struct {
	ServiceInUse   bool // running, or started by Windows
	ServiceKeys    bool // its store has keys, or may
	PageantRunning bool
	PuTTYKeys      bool
	OnePassword    bool
	KeePassXC      bool
	Git            bool
}

// sourcesOf guesses what the user comes from: Git Bash alone only when
// nothing else was found.
func sourcesOf(f wizardFacts) wizardSources {
	s := wizardSources{
		Service:     f.ServiceInUse || f.ServiceKeys,
		Pageant:     f.PageantRunning || f.PuTTYKeys,
		OnePassword: f.OnePassword,
		KeePassXC:   f.KeePassXC,
	}
	s.GitBash = f.Git && s == (wizardSources{})
	return s
}

// keysNote says what Import will do, given where the user comes from.
func keysNote(s wizardSources, toVault bool) string {
	var lines []string
	if s.Service {
		lines = append(lines, "Windows' ssh-agent: its keys are copied. Windows asks for an administrator, as only one may read them.")
	}
	if s.Pageant {
		lines = append(lines, "PuTTY: the .ppk files its sessions and Pageant use are imported.")
	}
	if toVault {
		lines = append(lines, "Key files in the config are copied into the vault.")
	} else {
		lines = append(lines, "Key files in ~/.ssh were added to the config already.")
	}
	if s.OnePassword || s.KeePassXC {
		lines = append(lines, "1Password and KeePassXC hand out no private keys: export the ones you need as files, then use Add keys.")
	}
	return strings.Join(lines, "\n")
}

// wizardFix is one of the Default page's choices that doctor has a fix for.
type wizardFix struct {
	control uint16
	check   string
}

var wizardFixes = []wizardFix{
	{idWizStopService, "win.sshagent-service"},
	{idWizTakePageant, "win.pageant-owner"},
	{idWizGitSSH, "git.ssh"},
}

// wizardOffers is which of the Default page's fixes there is a use for.
func wizardOffers(r doctor.Report) map[uint16]bool {
	out := map[uint16]bool{}
	for _, w := range wizardFixes {
		f, found := r.Find(w.check)
		out[w.control] = found && f.Fix != nil
	}
	return out
}
