package doctor

import (
	"context"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/openssh"
)

// device checks that keys in this kind of hardware can be used. A PC that has
// none of it is no problem, unless there are keys that need it.
func (e *env) device(kind string) func(context.Context) Result {
	return func(context.Context) Result {
		if !e.windows() {
			return skip("Windows only")
		}
		err := e.sys.Device(kind)
		if err == nil {
			return ok("available")
		}
		needed := kind == hw.KindCard && len(e.Config.Hardware) > 0
		if a := e.agent(); kind == hw.KindFIDO && a.Err == nil {
			for _, k := range a.Keys {
				needed = needed || openssh.IsSKType(agent.BaseKey(k).Type())
			}
		}
		if needed {
			return warn("the agent has keys that need it, and it cannot be used: %v", err)
		}
		return skip("%v", err)
	}
}
