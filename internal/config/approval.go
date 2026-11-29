package config

import (
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/style"
)

// ApprovalConfig is [approval]: what the agent asks the user before a key is
// used. The values match those of package approval, which this package cannot
// import.
type ApprovalConfig struct {
	Mode     string // "off" (the default), "new-app" or "every-use"
	Method   string // "click" (the default) or "hello"
	Remember string // "once", "15m", "1h" or "until-lock" (the default)
	Headless string // "deny" (the default) or "allow"
	// SkipTouch leaves asking about a security key's key to the security key.
	SkipTouch bool
}

// DefaultApproval is what a config with no [approval] means.
var DefaultApproval = ApprovalConfig{Mode: "off", Method: "click", Remember: "until-lock", Headless: "deny"}

type approvalSection struct {
	Mode     string `toml:"mode,omitempty"`
	Method   string `toml:"method,omitempty"`
	Remember string `toml:"remember,omitempty"`
	Headless string `toml:"headless,omitempty"`

	SkipTouch bool `toml:"skip_touch,omitempty"`
}

// approvalExample is the generated config's commented-out [approval] header.
var approvalExample = regexp.MustCompile(`(?m)^#[ \t]*\[approval\][ \t]*$`)

func approvalFromFile(s *approvalSection) (ApprovalConfig, error) {
	cfg := DefaultApproval
	if s == nil {
		return cfg, nil
	}
	cfg.SkipTouch = s.SkipTouch
	for _, f := range []struct {
		name, value string
		into        *string
		valid       []string
	}{
		{"mode", s.Mode, &cfg.Mode, []string{"off", "new-app", "every-use"}},
		{"method", s.Method, &cfg.Method, []string{"click", "hello"}},
		{"remember", s.Remember, &cfg.Remember, []string{"once", "15m", "1h", "until-lock"}},
		{"headless", s.Headless, &cfg.Headless, []string{"deny", "allow"}},
	} {
		v := strings.TrimSpace(f.value)
		if v == "" {
			continue
		}
		if !slices.Contains(f.valid, v) {
			return cfg, style.NewOutput().Error("[approval]." + f.name + " must be one of \"" + strings.Join(f.valid, "\", \"") + "\"").AsError()
		}
		*f.into = v
	}
	if cfg.Method == "hello" && goruntime.GOOS != "windows" {
		return cfg, style.NewOutput().Error("[approval].method = \"hello\" is Windows Hello, which is only on Windows").AsError()
	}
	return cfg, nil
}

// approvalForFile is [approval] as written to a file: only what is not the
// default, and nothing when all of it is.
func approvalForFile(cfg ApprovalConfig) *approvalSection {
	if cfg == (ApprovalConfig{}) || cfg == DefaultApproval {
		return nil
	}
	s := &approvalSection{SkipTouch: cfg.SkipTouch}
	for _, f := range []struct {
		value, def string
		into       *string
	}{
		{cfg.Mode, DefaultApproval.Mode, &s.Mode},
		{cfg.Method, DefaultApproval.Method, &s.Method},
		{cfg.Remember, DefaultApproval.Remember, &s.Remember},
		{cfg.Headless, DefaultApproval.Headless, &s.Headless},
	} {
		if f.value != f.def {
			*f.into = f.value
		}
	}
	return s
}

// lifetimeFromFile reads [agent].default_lifetime, where "" and "0" are none.
func lifetimeFromFile(s string) (time.Duration, error) {
	if s = strings.TrimSpace(s); s == "" || s == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second {
		return 0, style.NewOutput().Error("[agent].default_lifetime must be a length of time such as \"8h\" or \"30m\", or \"0\" for none").AsError()
	}
	return d, nil
}

func lifetimeForFile(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return d.String()
}
