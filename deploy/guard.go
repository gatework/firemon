package deploy

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
)

// Guard authorizes and leases the physical device across execution and save.
type Guard struct {
	Authorize func(device.Device) error
	Leases    *lease.Manager
	Holder    lease.Holder
	LeaseTTL  time.Duration
}

// ErrUnauthorized reports a deployment the operator may not perform.
var ErrUnauthorized = errors.New("deploy: not authorized")

func (g Guard) withDevice(ctx context.Context, dev device.Device, planID string, run func(context.Context) error) (err error) {
	if g.Authorize != nil {
		if err := g.Authorize(dev); err != nil {
			return failure.Wrap(failure.CodeInvalid, "deploy", errors.Join(ErrUnauthorized, err))
		}
	}
	if g.Leases == nil || !dev.Mgmt.IsValid() {
		return failure.New(failure.CodeInvalid, "deploy: a device lease and management address are required")
	}
	ttl := g.LeaseTTL
	if ttl < 0 {
		return failure.New(failure.CodeInvalid, "deploy: lease ttl must be positive")
	}
	if ttl == 0 {
		ttl = time.Hour
	}
	h := g.Holder
	if h.Tool == "" {
		h.Tool = "firemon"
	}
	// The lease manager renews an identical holder. Two processes submitting
	// the same plan must acquire distinct holders.
	h.Purpose = planID + "/" + rand.Text()
	deadline := time.Now().Add(ttl)
	set, err := g.Leases.Acquire(ctx, []string{lease.Key(dev)}, h, ttl)
	if err != nil {
		code := failure.CodeStorage
		if errors.Is(err, lease.ErrHeld) && !errors.Is(err, lease.ErrCleanup) {
			code = failure.CodeBusy
		} else if ctx.Err() != nil {
			code = failure.Primary(ctx.Err())
		}
		return failure.Wrap(code, "deploy: lease", err)
	}
	leased, finish := g.guardLease(ctx, &set, ttl, deadline)
	defer func() {
		cause := finish()
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer stop()
		if releaseErr := g.Leases.Release(release, set); releaseErr != nil {
			err = errors.Join(err, failure.Wrap(failure.CodeStorage, "deploy: release lease", releaseErr))
		}
		err = errors.Join(err, cause)
	}()
	if leased.Err() != nil {
		return context.Cause(leased)
	}
	return run(leased)
}

// guardLease counts time from before acquisition. Its independent expiry
// cancels in-flight I/O even if renewing the lease is blocked.
func (g Guard) guardLease(ctx context.Context, set *lease.Set, ttl time.Duration, deadline time.Time) (context.Context, func() error) {
	leased, cancel := context.WithCancelCause(ctx)
	lost := failure.New(failure.CodeUnconfirmed, "deploy: lease expired")
	if !time.Now().Before(deadline) {
		cancel(lost)
	}
	expiry := time.AfterFunc(time.Until(deadline), func() { cancel(lost) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer expiry.Stop()
		for {
			tick := time.NewTimer(time.Until(deadline) / 3)
			select {
			case <-leased.Done():
				tick.Stop()
				return
			case <-tick.C:
				start := time.Now()
				if !start.Before(deadline) {
					cancel(lost)
					return
				}
				renew, stop := context.WithTimeout(leased, max(time.Nanosecond, ttl/3))
				err := g.Leases.Renew(renew, set, ttl)
				stop()
				if err != nil {
					cancel(failure.Wrap(failure.CodeUnconfirmed, "deploy: renew lease", err))
					return
				}
				if !expiry.Stop() || !time.Now().Before(deadline) {
					cancel(lost)
					return
				}
				deadline = start.Add(ttl)
				expiry.Reset(time.Until(deadline))
			}
		}
	}()
	return leased, func() error {
		cause := context.Cause(leased)
		cancel(nil)
		<-done
		return cause
	}
}
