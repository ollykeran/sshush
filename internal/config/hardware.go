package config

import (
	"regexp"
	"strings"

	"github.com/ollykeran/sshush/internal/style"
)

// HardwareCard is the only [[hardware]] kind: a certificate Windows knows whose
// key is in a smartcard.
const HardwareCard = "cng-cert"

// Hardware is one of [[hardware]]: a smartcard, by its certificate's
// thumbprint, or with Auto every one there is.
type Hardware struct {
	Kind       string
	Thumbprint string
	Auto       bool
}

type hardwareSection struct {
	Kind       string `toml:"kind"`
	Thumbprint string `toml:"thumbprint,omitempty"`
	Auto       bool   `toml:"auto,omitempty"`
}

func hardwareFromFile(sections []hardwareSection) ([]Hardware, error) {
	var out []Hardware
	for _, s := range sections {
		if s.Kind != HardwareCard {
			return nil, style.NewOutput().Error("[[hardware]].kind must be \"" + HardwareCard + "\"").
				Info("Keys in a security key or the TPM have files, which go in [agent].key_paths or the vault.").AsError()
		}
		s.Thumbprint = strings.TrimSpace(s.Thumbprint)
		if (s.Thumbprint == "") != s.Auto {
			return nil, style.NewOutput().Error("each [[hardware]] needs either a thumbprint or auto = true").
				Info("'sshush hardware' lists the smartcards there are.").AsError()
		}
		out = append(out, Hardware(s))
	}
	return out, nil
}

func hardwareForFile(list []Hardware) []hardwareSection {
	var out []hardwareSection
	for _, h := range list {
		out = append(out, hardwareSection(h))
	}
	return out
}

var (
	hardwareHeader = regexp.MustCompile(`^\s*\[\[\s*hardware\s*\]\]\s*(#.*)?$`)
	autoKey        = regexp.MustCompile(`^\s*auto\s*=\s*true`)
)

// setCards adds the [[hardware]] that offers every smartcard to a config
// file's text, or takes out those that do. Any that name a smartcard stay.
func setCards(text string, on bool) string {
	if on {
		return strings.TrimRight(text, "\n") + "\n\n[[hardware]]\nkind = \"" + HardwareCard + "\"\nauto = true\n"
	}
	lines := strings.Split(text, "\n")
	var out []string
	for i := 0; i < len(lines); {
		if !hardwareHeader.MatchString(lines[i]) {
			out = append(out, lines[i])
			i++
			continue
		}
		// It ends where the next table does, or at a comment or blank line
		// after its last key, which is not its own.
		end, auto := i+1, false
		for j := i + 1; j < len(lines) && !anyHeader.MatchString(lines[j]); j++ {
			if t := strings.TrimSpace(lines[j]); t != "" && t[0] != '#' {
				end, auto = j+1, auto || autoKey.MatchString(lines[j])
			}
		}
		if !auto {
			out = append(out, lines[i:end]...)
		} else if len(out) > 0 && out[len(out)-1] == "" && (end == len(lines) || lines[end] == "") {
			out = out[:len(out)-1]
		}
		i = end
	}
	return strings.Join(out, "\n")
}
