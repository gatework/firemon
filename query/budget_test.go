package query_test

import (
	"math"
	"testing"

	"github.com/gatework/firemon/query"
)

func TestWorkExhaustionIsPermanent(t *testing.T) {
	t.Parallel()
	for _, cost := range []int{-1, math.MaxInt} {
		ctx := query.WithWorkBudget(t.Context(), 1)
		if query.TakeWork(ctx, cost) || !query.WorkExhausted(ctx) {
			t.Errorf("invalid or excessive cost %d was accepted", cost)
		}
		if query.TakeWork(ctx, cost) || query.TakeWork(ctx, 0) || !query.WorkExhausted(ctx) {
			t.Errorf("cost %d restored an exhausted budget", cost)
		}
	}
}
