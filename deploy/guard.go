package deploy

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"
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
	set, err := g.Leases.Acquire(ctx, []string{lease.Key(dev)}, h, ttl)
	if err != nil {
		return failure.Wrap(failure.CodeBusy, "deploy: lease", err)
	}
	leased, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(max(time.Nanosecond, ttl/3))
		defer tick.Stop()
		for {
			select {
			case <-leased.Done():
				return
			case <-tick.C:
				renew, stop := context.WithTimeout(leased, max(time.Nanosecond, ttl/3))
				err := g.Leases.Renew(renew, &set, ttl)
				stop()
				if err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	defer func() {
		cause := context.Cause(leased)
		cancel(nil)
		<-done
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer stop()
		err = errors.Join(err, cause, g.Leases.Release(release, set))
	}()
	return run(leased)
}
