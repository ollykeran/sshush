package config

import (
	"errors"
	"os"
	"strings"
)

// ErrNotText reports a file that is not text sshush can edit safely.
var ErrNotText = errors.New("it is not a text file sshush can edit")

// TextFile is a text file to edit, in whatever encoding and with whatever line
// ends it is in.
type TextFile struct {
	// Text has \n line ends, and is "" when there is no file.
	Text string
	enc  textEncoding
	crlf bool
}

// ReadTextFile reads the file at path, which need not be there.
func ReadTextFile(path string) (TextFile, error) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return TextFile{}, err
	}
	text, enc, ok := decodeTextFile(data)
	if !ok {
		return TextFile{}, ErrNotText
	}
	f := TextFile{Text: strings.ReplaceAll(text, "\r\n", "\n"), enc: enc}
	crlfs := strings.Count(text, "\r\n")
	f.crlf = crlfs > 0
	if crlfs > 0 && crlfs != strings.Count(text, "\n") {
		// Both kinds: each line keeps its own, and those added get \n.
		f.Text, f.crlf = text, false
	}
	return f, nil
}

// Bytes is the file with text in place of its own.
func (f TextFile) Bytes(text string) []byte {
	if f.crlf {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	return encodeFile(text, f.enc)
}
