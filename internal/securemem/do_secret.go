//go:build goexperiment.runtimesecret && linux && (amd64 || arm64)

package securemem

import "runtime/secret"

const secretRuntime = true

func do(f func()) { secret.Do(f) }
