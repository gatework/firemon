package query

import (
	"context"
	"sync/atomic"
)

// DefaultWorkBudget bounds cumulative rule, path and partition work across
// placement, evaluation and replay of one request.
const DefaultWorkBudget = 8 * DefaultMaxSpaces

type workBudgetKey struct{}

// WithWorkBudget starts a cumulative evaluation budget. Nested calls keep
// the existing budget. A nonpositive limit uses DefaultWorkBudget.
func WithWorkBudget(ctx context.Context, limit int) context.Context {
	if ctx.Value(workBudgetKey{}) != nil {
		return ctx
	}
	budget := new(atomic.Int64)
	budget.Store(int64(positiveOr(limit, DefaultWorkBudget)))
	return context.WithValue(ctx, workBudgetKey{}, budget)
}

// TakeWork reserves work before expanding a partition or evaluating a rule.
func TakeWork(ctx context.Context, cost int) bool {
	budget, ok := ctx.Value(workBudgetKey{}).(*atomic.Int64)
	return !ok || budget.Add(-int64(cost)) >= 0
}

// WorkExhausted reports whether the analysis tried to exceed its budget.
func WorkExhausted(ctx context.Context) bool {
	budget, ok := ctx.Value(workBudgetKey{}).(*atomic.Int64)
	return ok && budget.Load() < 0
}
