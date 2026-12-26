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
	if !ok {
		return cost >= 0
	}
	// A failed reservation is terminal. Subtracting from a negative
	// balance could overflow and silently grant additional work.
	for {
		left := budget.Load()
		if cost < 0 || left < int64(cost) {
			budget.Store(-1)
			return false
		}
		if budget.CompareAndSwap(left, left-int64(cost)) {
			return true
		}
	}
}

// WorkExhausted reports whether the analysis tried to exceed its budget.
func WorkExhausted(ctx context.Context) bool {
	budget, ok := ctx.Value(workBudgetKey{}).(*atomic.Int64)
	return ok && budget.Load() < 0
}
