package cli

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestFleetCancellationJoinsActiveWorkers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	workers := runtime.GOMAXPROCS(0)
	var started, finished atomic.Int64
	err := eachParallel(ctx, workers+3, func(_ int) error {
		if started.Add(1) == int64(workers) {
			cancel()
		}
		<-ctx.Done()
		finished.Add(1)
		return nil
	})
	if !errors.Is(err, context.Canceled) || started.Load() != int64(workers) || finished.Load() != started.Load() {
		t.Fatalf("started %d, finished %d, error %v", started.Load(), finished.Load(), err)
	}
}
