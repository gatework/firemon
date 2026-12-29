package deploy

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/firemon"
)

// verify reads the original target once under its physical lease. It checks
// the policy at the time of readback and records the observed fingerprint.
func verify(ctx context.Context, open Opener, guard Guard, journal apply.Journal, req Request, previous Receipt, now func() time.Time) (r Receipt, err error) {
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
		v := &observationPlan{checkedPlan: p}
		attempt, err := apply.Begin(ctx, apply.Request[*firemon.Firewall]{Mode: apply.ModeDryRun, Plan: v, Journal: observationJournal{journal, v}, Now: now})
		if err != nil {
			return err
		}
		opErr := ctx.Err()
		step := progress{receipt: &r, plan: p, publication: req.Publication}
		var closeErr error
		if opErr == nil {
			opErr, closeErr = open(ctx, func(ctx context.Context, s Session) error {
				step.session = s
				return observe(ctx, attempt, req, v, &step, now)
			})
		}
		step.session = nil
		opErr = errors.Join(opErr, step.publish(ctx, closeErr))
		r.Record, closeErr = attempt.Finalize(ctx, apply.StageVerify, opErr, closeErr)
		r.Record.Observed = v.observed
		r.Settled = true
		r.ReportUnconfirmed = r.Record.Unconfirmed || closeErr != nil
		return closeErr
	})
	r.Interrupted = failure.Cancelled(err)
	return r, err
}

// observe records the fresh fingerprint even for an unexpected result.
func observe(ctx context.Context, attempt *apply.Attempt[*firemon.Firewall], req Request, v *observationPlan, step *progress, now func() time.Time) error {
	s, r := step.session, step.receipt
	p := v.checkedPlan
	v.check = func(fw *firemon.Firewall) (change.Readiness, error) {
		if err := step.active(ctx, req.Device, p.requireActive || fw.HAEnabled()); err != nil {
			return 0, err
		}
		v.observed = evidence.Digest(fw.Fingerprint())
		switch v.observed {
		case p.expected:
			at := now()
			if r.Persistence == Confirmed && approvalExpired(req, fw, at) {
				// Prove the saved result at approval time only for this read.
				// An expired grant cannot authorize a new write or live access.
				if err := req.Plan.VerifyResultContext(ctx, fw, req.Review.ReviewedAt()); err != nil {
					return 0, err
				}
				r.WindowExpired = true
				return change.Satisfied, nil
			}
			return change.Satisfied, req.Plan.VerifyResultContext(ctx, fw, at)
		case p.baseline:
			// Reconciliation asks whether the exact original configuration
			// is present. A fresh apply must separately prove current eligibility.
			return change.Ready, p.checkConfig(fw)
		default:
			return 0, failure.Wrap(failure.CodeUnconfirmed, "verify", ErrUnexpectedReadback)
		}
	}
	var err error
	transport := &readSession{Session: s, profile: p.profile, unversioned: req.Unversioned, version: &r.LiveVersion}
	r.Record, err = attempt.Execute(ctx, transport)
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
		step.stagePublication(persistence)
	}
	return err
}

func approvalExpired(req Request, fw *firemon.Firewall, at time.Time) bool {
	if issued := req.Review.ReviewedAt(); issued.IsZero() || !issued.Before(at) {
		return false
	}
	for _, step := range req.Plan.Steps() {
		if end := step.Intent.Until; !end.IsZero() && !at.Before(end) {
			return true
		}
		if name := step.Intent.Schedule; name != "" {
			for _, s := range fw.Config().Schedules {
				if s.Name == name && ended(s, at) {
					return true
				}
			}
		}
	}
	return false
}

func ended(s firemon.Schedule, at time.Time) bool {
	if len(s.Windows) == 0 || len(s.Recurrences) != 0 || s.Unsupported != "" {
		return false
	}
	for _, w := range s.Windows {
		if w.End.IsZero() || at.Before(w.End) {
			return false
		}
	}
	return true
}

type observationJournal struct {
	apply.Journal
	plan *observationPlan
}

func (j observationJournal) Write(ctx context.Context, rec apply.Record) error {
	rec.Observed = j.plan.observed
	return j.Journal.Write(ctx, rec)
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
	if open == nil {
		return nil, "", ErrReviewMismatch
	}
	if err := validateTarget(review, target); err != nil {
		return nil, "", err
	}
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
			if review.DeploymentProfile().OptionalVersion && cfg.Version != "" {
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
