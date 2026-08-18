package trace

import "context"

type contextKey struct{}

// WithTraceEnabled returns a child context with trace mode on.
// Pass this context into the vpol engine to enable DecisionTrace population.
func WithTraceEnabled(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKey{}, true)
}

// TraceEnabled reports whether trace mode is active in ctx.
func TraceEnabled(ctx context.Context) bool {
	v, _ := ctx.Value(contextKey{}).(bool)
	return v
}
