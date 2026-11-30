package audit

import (
	"github.com/ollykeran/sshush/internal/agent"
	"golang.org/x/sys/windows/svc/eventlog"
)

// eventSource is the source the events are under, in the Application log.
const eventSource = "sshush"

// Event IDs: one for what worked, one for what did not.
const (
	eventOK     = 1
	eventFailed = 2
)

type windowsLog struct{ l *eventlog.Log }

func openSystemLog() (systemLog, error) {
	l, err := eventlog.Open(eventSource)
	if err != nil {
		return nil, err
	}
	return windowsLog{l}, nil
}

func (w windowsLog) write(e agent.Event) {
	if e.Result == agent.ResultFailed {
		_ = w.l.Warning(eventFailed, Line(e))
		return
	}
	_ = w.l.Info(eventOK, Line(e))
}

func (w windowsLog) close() { _ = w.l.Close() }
