package masking

import "context"

// localGuard is the in-process entity detector.
type localGuard interface {
	Prepare(ctx context.Context) error
	Download(ctx context.Context) error
	Detect(ctx context.Context, text string) ([]Span, error)
	Status() GuardStatus
	Close() error
}
