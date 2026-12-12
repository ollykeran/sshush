package tray

import (
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/quickunlock"
)

// TestDialogNames checks that a screen reader has a name for each control of a
// dialog that takes the focus, its own text or that of the label before it,
// and that no two answer to the same Alt key.
func TestDialogNames(t *testing.T) {
	local := agent.ApprovalRequest{ID: "r", KeyComment: "work", Cacheable: true, Client: agent.Client{Via: agent.ViaPipe}}
	once := local
	once.Cacheable = false
	unlock := inputSpec{title: "sshush", message: "Enter it.", okLabel: "Unlock", extraLabel: "Use &recovery phrase…", masked: true}
	for name, template := range map[string][]uint16{
		"unlock":        inputTemplate(unlock),
		"hello":         inputTemplate(helloUnlockSpec(quickunlock.Hello)),
		"TPM":           inputTemplate(helloUnlockSpec(quickunlock.TPM)),
		"phrase":        phraseTemplate("Keep it safe."),
		"host keys":     hostsAddTemplate(),
		"approval":      approvalTemplate(local, agent.ApprovalState{}),
		"approval once": approvalTemplate(once, agent.ApprovalState{}),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, ids, classes, texts, _ := readTemplateNames(t, template)
			keys := map[string]uint16{}
			for i, id := range ids {
				if classes[i] == classStatic {
					continue
				}
				if texts[i] == "" && (i == 0 || classes[i-1] != classStatic || texts[i-1] == "") {
					t.Errorf("control %d has no name", id)
				}
				_, after, ok := strings.Cut(texts[i], "&")
				if !ok || after == "" {
					continue
				}
				key := strings.ToLower(after[:1])
				if other, taken := keys[key]; taken {
					t.Errorf("Alt+%s is for both %d and %d", key, other, id)
				}
				keys[key] = id
			}
		})
	}
}
