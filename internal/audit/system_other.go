//go:build !windows

package audit

import "errors"

func openSystemLog() (systemLog, error) { return nil, errors.New("only on Windows") }
