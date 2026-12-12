package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/secretinput"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"golang.org/x/term"
)

var errPassphraseCancelled = errors.New("cli: passphrase input cancelled")

// ErrPassphrasesDoNotMatch is returned when confirmation does not match the first entry.
var ErrPassphrasesDoNotMatch = errors.New("cli: passphrases do not match")

// ClearBytes overwrites b with zeros, and gives it back if it is from
// securemem.New, as the passphrases read here are. Use after handling
// sensitive passphrase material.
func ClearBytes(b []byte) { securemem.Free(b) }

// ReadPassphraseWithConfirm prompts twice (with two blank lines between, matching vault init UX)
// and returns the passphrase if both entries match. The confirmation buffer is cleared before return.
// On mismatch, both buffers are cleared. Caller should ClearBytes the returned slice when done.
func ReadPassphraseWithConfirm(firstPrompt, confirmPrompt string) ([]byte, error) {
	passphrase, err := readPassphrase(firstPrompt)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr)
	confirm, err := readPassphrase(confirmPrompt)
	if err != nil {
		ClearBytes(passphrase)
		return nil, err
	}
	if string(passphrase) != string(confirm) { // compared, not copied
		ClearBytes(passphrase)
		ClearBytes(confirm)
		return nil, ErrPassphrasesDoNotMatch
	}
	ClearBytes(confirm)
	return passphrase, nil
}

// stdinLineReader is a shared reader for non-TTY stdin so multiple readPassphrase
// calls consume one line each instead of buffering the whole stream in the first call.
var stdinLineReader struct {
	sync.Once
	r *bufio.Reader
}

// readPassphrase reads a line from stdin. If stdin is a TTY, runs a Bubble Tea
// prompt with theme-styled box and password input. The returned slice is in
// secure memory and must be cleared by the caller (ClearBytes).
func readPassphrase(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		return readPassphraseStyled(prompt)
	}
	// stdin is a pipe (e.g. test or script): read a line without terminal ioctl.
	// Use a single shared reader so multiple prompts consume one line each.
	stdinLineReader.Do(func() { stdinLineReader.r = bufio.NewReader(os.Stdin) })
	fmt.Fprint(os.Stderr, prompt)
	line, err := readSecretLine(stdinLineReader.r)
	if err != nil {
		return nil, fmt.Errorf("cli: read passphrase from stdin: %w", err)
	}
	// A line piped from PowerShell ends in CRLF; the CR is not part of the passphrase.
	n := len(line) - 1 // the \n
	if n > 0 && line[n-1] == '\r' {
		n--
	}
	clear(line[n:])
	return line[:n], nil
}

// readSecretLine reads up to and including a newline into secure memory. It
// reads with ReadSlice, which hands back r's own buffer, so the line is copied
// out of it once and r's copy cleared, leaving none on the heap. Like
// ReadString, a line with no newline before the end is an error.
func readSecretLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		longer := securemem.New(len(line) + len(chunk))
		copy(longer, line)
		copy(longer[len(line):], chunk)
		securemem.Free(line)
		clear(chunk)
		line = longer
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			securemem.Free(line)
			return nil, err
		}
		return line, nil
	}
}

// passphraseModel is a Bubble Tea model for a single passphrase prompt with styled box.
type passphraseModel struct {
	prompt        string
	input         secretinput.Model
	boxStyle      lipgloss.Style
	done          bool
	cancelled     bool
	lastLineCount int // height of last View render; used to erase the block after Run (see bubbletea close + EraseScreenBelow)
}

func readPassphraseStyled(prompt string) ([]byte, error) {
	boxStyle, focusStyle, blurredStyle := style.StylesForInput()
	in := secretinput.New()
	in.Placeholder = "••••••••"
	in.Width = 40
	in.Styles = secretinput.Styles{
		Focused: secretinput.StyleState{Prompt: focusStyle, Text: focusStyle, Placeholder: focusStyle},
		Blurred: secretinput.StyleState{Prompt: blurredStyle, Text: blurredStyle, Placeholder: blurredStyle},
		Cursor:  lipgloss.NewStyle().Background(style.InputCursorColor()),
	}
	m := passphraseModel{
		prompt:   prompt,
		input:    in,
		boxStyle: boxStyle,
	}
	prog := tea.NewProgram(&m, tea.WithInput(os.Stdin), tea.WithOutput(os.Stderr))
	final, err := prog.Run()
	pm, _ := final.(*passphraseModel)
	if pm != nil && pm.lastLineCount > 0 {
		eraseInlineBlock(os.Stderr, pm.lastLineCount)
	}
	if err != nil {
		return nil, fmt.Errorf("cli: run passphrase prompt: %w", err)
	}
	if pm == nil {
		return nil, fmt.Errorf("cli: passphrase prompt failed")
	}
	if pm.cancelled {
		pm.input.Reset()
		return nil, errPassphraseCancelled
	}
	return pm.input.Take(), nil
}

func (m *passphraseModel) Init() tea.Cmd {
	return m.input.Focus()
}

func (m *passphraseModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.done || m.cancelled {
		return m, tea.Quit
	}
	if key, ok := msg.(tea.KeyPressMsg); ok {
		switch key.String() {
		case "enter":
			m.done = true
			return m, tea.Quit
		case "esc", "ctrl+c":
			m.cancelled = true
			return m, tea.Quit
		}
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *passphraseModel) View() tea.View {
	label := m.prompt
	if label != "" && !strings.HasSuffix(label, " ") {
		label += " "
	}
	inner := label + m.input.View()
	rendered := m.boxStyle.Render(inner)
	m.lastLineCount = lipgloss.Height(rendered)
	v := tea.NewView(rendered)
	// Main buffer (not alt screen): prompt stays in normal scrollback like Unix passwd.
	return v
}

// eraseInlineBlock clears n lines ending at the cursor row. After a non-alt Bubble Tea
// program exits, the cursor sits on the bottom frame line and close() may use
// EraseScreenBelow, which strips the bottom border; clearing the whole block removes
// the passphrase UI so the next stderr line prints cleanly.
func eraseInlineBlock(w io.Writer, n int) {
	for i := 0; i < n; i++ {
		fmt.Fprint(w, "\r\033[2K")
		if i < n-1 {
			fmt.Fprint(w, "\033[1A")
		}
	}
}

// keyPassphrasePrompt returns a [keys.PassphraseFunc] that asks for a key
// file's passphrase on the terminal (or reads it from piped stdin), saying so
// when the last one given was wrong.
func keyPassphrasePrompt() keys.PassphraseFunc {
	asked := map[string]int{}
	return func(path string) ([]byte, error) {
		n := asked[path]
		asked[path]++
		prompt := fmt.Sprintf("Passphrase for %s:", utils.DisplayPath(path))
		if n > 0 {
			prompt = fmt.Sprintf("Wrong passphrase. Try again for %s:", utils.DisplayPath(path))
		}
		return readPassphrase(prompt)
	}
}

// describeKeyLoadError turns an error loading a key file into what to tell
// the user.
func describeKeyLoadError(err error) string {
	switch {
	case errors.Is(err, errPassphraseCancelled):
		return "cancelled: no passphrase given"
	case errors.Is(err, keys.ErrWrongPassphrase):
		return fmt.Sprintf("incorrect passphrase (tried %d times)", keys.MaxPassphraseAttempts)
	}
	return err.Error()
}
