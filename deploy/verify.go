package deploy

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/firemon"
)

// Verify reads the original target once under its physical lease. It checks
// the policy at the time of readback and records the observed fingerprint.
func Verify(ctx context.Context, open Opener, guard Guard, journal apply.Journal, req Request, previous Receipt, now func() time.Time) (r Receipt, err error) {
	if open == nil || journal == nil || req.Review == nil || req.Plan == nil {
		return r, errors.New("deploy: verification requires an open session, journal and reviewed plan")
	}
	if now == nil {
		now = time.Now
	}
	req.Device = normalizeTarget(req.Device)
	p, err := newCheckedPlan(req, req.Review.Script(), now)
	if err != nil {
		return r, err
	}
	r = Receipt{ReviewDigest: p.reviewDigest, Writes: Skipped, Readback: Skipped, Persistence: previous.Persistence, Snapshot: Skipped, LiveVersion: previous.LiveVersion}
	err = guard.withDevice(ctx, req.Device, string(r.ReviewDigest), func(ctx context.Context) error {
		opErr, closeErr := open(ctx, func(ctx context.Context, s Session) error {
			return observe(ctx, s, journal, req, p, &r, now)
		})
		if r.Record.Status == "" {
			if opErr == nil {
				opErr = errors.New("deploy: opener supplied no session")
			}
			return errors.Join(opErr, closeErr)
		}
		r.Record, closeErr = apply.Finalize(ctx, journal, r.Record, closeErr)
		r.Settled = true
		r.ReportUnconfirmed = r.Record.Unconfirmed || closeErr != nil
		return errors.Join(opErr, closeErr)
	})
	r.Interrupted = failure.Cancelled(err)
	return r, err
}

// observe records the fresh fingerprint even for an unexpected result.
func observe(ctx context.Context, s Session, j apply.Journal, req Request, p *checkedPlan, r *Receipt, now func() time.Time) error {
	v := observationPlan{checkedPlan: p}
	v.check = func(fw *firemon.Firewall) (change.Readiness, error) {
		if err := (&progress{session: s, receipt: r}).active(ctx, req.Device, p.requireActive || fw.HAEnabled()); err != nil {
			return 0, err
		}
		v.observed = evidence.Digest(fw.Fingerprint())
		switch v.observed {
		case p.expected:
			return change.Satisfied, req.Plan.VerifyResultContext(ctx, fw, now())
		case p.baseline:
			return change.Ready, req.Plan.VerifyBeforeContext(ctx, fw, now())
		default:
			return 0, failure.Wrap(failure.CodeUnconfirmed, "verify", ErrUnexpectedReadback)
		}
	}
	var err error
	transport := &readSession{Session: s, unversioned: req.UnversionedPAN, version: &r.LiveVersion}
	r.Record, err = apply.Run(ctx, apply.Request[*firemon.Firewall]{Mode: apply.ModeDryRun, Plan: &v, Session: transport, Journal: j, Now: now})
	if v.observed != "" {
		r.Record.Observed = v.observed
		r.Record.Unconfirmed = true
	}
	r.Readback = Confirmed
	if err != nil {
		r.Readback = Unconfirmed
	}
	if pub := req.Publication; v.observed != "" && pub != nil {
		fw, raw, at := s.Readback()
		if fw == nil || fw != transport.raw || raw == "" || at.IsZero() {
			return errors.Join(err, ErrSnapshot)
		}
		r.ObservedAt = at
		persistence := Unconfirmed
		if v.observed == p.expected {
			persistence = r.Persistence
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		r.SnapshotName, r.Environment = pub.Name, pub.Environment
		if pub.Begin != nil {
			if beginErr := pub.Begin(pctx, fw, raw, at, at); beginErr != nil {
				return errors.Join(err, ErrSnapshot, beginErr)
			}
		}
		p.observed = fw
		step := progress{session: s, receipt: r, plan: p, publication: pub}
		return errors.Join(err, step.publish(pctx, persistence))
	}
	return err
}

type observationPlan struct {
	*checkedPlan
	observed evidence.Digest
	check    func(*firemon.Firewall) (change.Readiness, error)
}

func (v *observationPlan) Precheck(fw *firemon.Firewall) (change.Readiness, error) {
	if fw == nil {
		return 0, firemon.ErrInvalidConfig
	}
	if fw.Vendor().PlatformKey() != v.target.Platform || fw.VirtualSystem() != "" {
		return 0, ErrReviewMismatch
	}
	return v.check(fw)
}

func (v *observationPlan) Commands() []change.Command { return nil }

// ReadBaseline obtains the source model for a previously portable approval.
// Deployment repeats the comparison inside its own lease before writing.
func ReadBaseline(ctx context.Context, open Opener, guard Guard, target device.Device, review Review) (cfg *firemon.Config, liveVersion string, err error) {
	target = normalizeTarget(target)
	err = guard.withDevice(ctx, target, string(review.Digest()), func(ctx context.Context) error {
		op, closeErr := open(ctx, func(ctx context.Context, s Session) error {
			fw, err := s.Read(ctx)
			if err != nil {
				return err
			}
			if fw == nil {
				return ErrDrift
			}
			cfg = fw.Config()
			liveVersion = cfg.Version
			if err := (&progress{session: s, receipt: &Receipt{}}).active(ctx, target, review.RequireActive() || fw.HAEnabled()); err != nil {
				return err
			}
			if evidence.Digest(fw.Fingerprint()) == review.Baseline() {
				return nil
			}
			if cfg.Vendor == firemon.VendorPaloAlto && cfg.Version != "" {
				cfg = cfg.Clone()
				cfg.Version = ""
				fw, err = firemon.Compile(cfg)
				if err == nil && evidence.Digest(fw.Fingerprint()) == review.Baseline() {
					return nil
				}
			}
			return ErrDrift
		})
		if cfg == nil && op == nil {
			op = ErrDrift
		}
		return errors.Join(op, closeErr)
	})
	return cfg, liveVersion, err
}
