package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
)

// LogConfig is [log]: the agent's record of what it was asked, and by whom.
type LogConfig struct {
	Level        string // "off", "info" (the default) or "debug"
	File         string // "" means the platform default
	MaxSizeMB    int    // size the file is rotated at
	Keep         int    // rotated files kept
	ListRequests bool   // also record key listings at info
	EventLog     bool   // also write to the Windows Event Log
}

// DefaultLog is what a config with no [log] means.
var DefaultLog = LogConfig{Level: "info", MaxSizeMB: 10, Keep: 3}

// maxLogSizeMB keeps max_size_mb to something a file can be.
const maxLogSizeMB = 10240

// WriteLogLevelToPath sets [log].level and [log].list_requests in the config
// file at path, editing only those lines (see WriteCoreSettingsToPath). The
// generated config's commented-out example of [log] becomes the table.
func WriteLogLevelToPath(path, level string, listRequests bool) error {
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		if doc.Log == nil {
			text = logExample.ReplaceAllString(text, "[log]")
		}
		list := ""
		if listRequests {
			list = "list_requests = true"
		}
		text = setKey(text, "log", "list_requests", list)
		return setKey(text, "log", "level", fmt.Sprintf("level = %q", level)), nil
	}, func(edited configDocument) error {
		cfg, err := logFromFile(edited.Log)
		if err != nil {
			return err
		}
		if cfg.Level != level || cfg.ListRequests != listRequests {
			return fmt.Errorf("edit config: could not set [log].level in %s; set it there by hand", utils.DisplayPath(path))
		}
		return nil
	})
}

// logExample is the generated config's commented-out [log] header.
var logExample = regexp.MustCompile(`(?m)^#[ \t]*\[log\][ \t]*$`)

type logSection struct {
	Level string `toml:"level,omitempty"`
	File  string `toml:"file,omitempty"`
	// Pointers, so that leaving them out and 0 differ.
	MaxSizeMB    *int `toml:"max_size_mb,omitempty"`
	Keep         *int `toml:"keep,omitempty"`
	ListRequests bool `toml:"list_requests,omitempty"`
	EventLog     bool `toml:"event_log,omitempty"`
}

func logFromFile(s *logSection) (LogConfig, error) {
	cfg := DefaultLog
	if s == nil {
		return cfg, nil
	}
	switch level := strings.TrimSpace(s.Level); level {
	case "":
	case "off", "info", "debug":
		cfg.Level = level
	default:
		return cfg, style.NewOutput().Error("[log].level must be \"off\", \"info\" or \"debug\"").AsError()
	}
	if s.MaxSizeMB != nil {
		if *s.MaxSizeMB < 1 || *s.MaxSizeMB > maxLogSizeMB {
			return cfg, style.NewOutput().Error("[log].max_size_mb must be from 1 to 10240").AsError()
		}
		cfg.MaxSizeMB = *s.MaxSizeMB
	}
	if s.Keep != nil {
		if *s.Keep < 0 || *s.Keep > 100 {
			return cfg, style.NewOutput().Error("[log].keep must be from 0 to 100").AsError()
		}
		cfg.Keep = *s.Keep
	}
	cfg.File, cfg.ListRequests, cfg.EventLog = strings.TrimSpace(s.File), s.ListRequests, s.EventLog
	return cfg, nil
}

// logForFile is [log] as written to a file: only what is not the default, and
// nothing when all of it is. A Config made without it is the same as default.
func logForFile(cfg LogConfig) *logSection {
	if cfg == (LogConfig{}) || cfg == DefaultLog {
		return nil
	}
	s := &logSection{File: cfg.File, ListRequests: cfg.ListRequests, EventLog: cfg.EventLog}
	if cfg.Level != DefaultLog.Level {
		s.Level = cfg.Level
	}
	if cfg.MaxSizeMB != DefaultLog.MaxSizeMB {
		s.MaxSizeMB = &cfg.MaxSizeMB
	}
	if cfg.Keep != DefaultLog.Keep {
		s.Keep = &cfg.Keep
	}
	return s
}
