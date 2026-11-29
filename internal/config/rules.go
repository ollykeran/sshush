package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
)

// KeyRule is one of [[agent.rules]]: the hosts a key is offered to.
type KeyRule struct {
	// Key is the key's fingerprint, its comment, or the path of its file.
	Key   string
	Hosts []string
}

type ruleSection struct {
	Key   string   `toml:"key"`
	Hosts []string `toml:"hosts"`
}

func rulesFromFile(sections []ruleSection) ([]KeyRule, error) {
	var out []KeyRule
	for _, s := range sections {
		if strings.TrimSpace(s.Key) == "" {
			return nil, style.NewOutput().Error("each [[agent.rules]] needs a key: its fingerprint, its comment or the path of its file").AsError()
		}
		if err := knownhosts.CheckPatterns(s.Hosts); err != nil {
			return nil, style.NewOutput().Error(fmt.Sprintf("[[agent.rules]] for %s: %v", s.Key, err)).AsError()
		}
		out = append(out, KeyRule(s))
	}
	return out, nil
}

func rulesForFile(rules []KeyRule) []ruleSection {
	var out []ruleSection
	for _, r := range rules {
		out = append(out, ruleSection(r))
	}
	return out
}

var (
	rulesHeader = regexp.MustCompile(`^\s*\[\[\s*agent\s*\.\s*rules\s*\]\]\s*(#.*)?$`)
	anyHeader   = regexp.MustCompile(`^\s*\[`)
	anyKey      = regexp.MustCompile(`^\s*[A-Za-z0-9_"'-]+\s*=`)
	hostsKey    = keyPattern("hosts")
)

// WriteKeyRule makes the config file at path offer a key to hosts: it changes
// the first of [[agent.rules]] that names the key as one of names does, or adds
// one for the first of names. With no hosts the rule is taken out. Like
// WriteCoreSettingsToPath it edits the file's text, and only those lines.
func WriteKeyRule(path string, names, hosts []string) error {
	if err := knownhosts.CheckPatterns(hosts); err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("edit config: no key to make a rule for")
	}
	find := func(doc configDocument) int {
		return slices.IndexFunc(doc.Agent.Rules, func(r ruleSection) bool { return slices.Contains(names, r.Key) })
	}
	var want []ruleSection
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		i := find(doc)
		want = slices.Clone(doc.Agent.Rules)
		switch {
		case i < 0 && len(hosts) == 0:
			return text, nil
		case i < 0:
			want = append(want, ruleSection{names[0], hosts})
			if text != "" && !strings.HasSuffix(text, "\n") {
				text += "\n"
			}
			return text + "\n[[agent.rules]]\nkey = " + tomlLiteral(names[0]) + "\nhosts = " + tomlArray(hosts) + "\n", nil
		case len(hosts) == 0:
			want = slices.Delete(want, i, i+1)
		default:
			want[i].Hosts = hosts
		}
		return editRule(text, i, hosts), nil
	}, func(edited configDocument) error {
		same := slices.EqualFunc(edited.Agent.Rules, want, func(a, b ruleSection) bool { return a.Key == b.Key && slices.Equal(a.Hosts, b.Hosts) })
		if !same {
			return fmt.Errorf("edit config: could not change [[agent.rules]]; edit %s by hand", utils.DisplayPath(path))
		}
		return nil
	})
}

// editRule changes the hosts of the n-th of [[agent.rules]] in text, or with
// none takes it out. Comments stay.
func editRule(text string, n int, hosts []string) string {
	lines := strings.Split(text, "\n")
	var out []string
	rule, inside := -1, false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		switch {
		case rulesHeader.MatchString(l):
			rule++
			inside = rule == n
			if inside && len(hosts) == 0 {
				continue
			}
		case anyHeader.MatchString(l):
			inside = false
		case anyKey.MatchString(l):
			end := valueEnd(lines, i)
			switch {
			case inside && len(hosts) == 0:
			case inside && hostsKey.MatchString(l):
				indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
				out = append(out, indent+"hosts = "+tomlArray(hosts))
			default:
				out = append(out, lines[i:end+1]...)
			}
			i = end
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
