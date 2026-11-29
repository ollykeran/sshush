//go:build !windows && !linux && !darwin

package autolock

import (
	"context"
	"time"
)

type source struct{}

// NewSource watches nothing here.
func NewSource() Source { return source{} }

func (source) Idle() time.Duration { return 0 }

func (source) Watch(ctx context.Context, _ func(Event)) error {
	<-ctx.Done()
	return nil
}
