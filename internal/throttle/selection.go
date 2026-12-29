package throttle

import (
	"context"
	"time"
)

// Selection overrides only capacities on an already validated route.
// Observation time is checked by Redis again after the pacing wait.
type Selection struct {
	Capacities []int
	Attribute  string
	ObservedAt int64
	MaxAge     time.Duration
	Value      string
}

type selectionKey struct{}

func WithSelection(ctx context.Context, s Selection) context.Context {
	return context.WithValue(ctx, selectionKey{}, s)
}
