package deploy

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/firemon"
)

// Attempt identifies one invocation. A repeated apply gets its own ID and
// retains the original physical receipt, including its Origin.
type Attempt struct {
	Receipt
	ID          string       `json:"execution_id"`
	Plan        string       `json:"plan"`
	Source      string       `json:"source_execution_id,omitempty"`
	Operation   string       `json:"operation"`
	Status      string       `json:"status"`
	Failure     failure.Code `json:"failure,omitempty"`
	Observation string       `json:"observation,omitempty"`
}

// AttemptLog binds one invocation to a physical member and an immutable
// approval. Lock serializes the two entry points across plans and processes.
// Mark must be durable before a write. Clear may only remove its named owner.
type AttemptLog interface {
	Close() error
	ID() string
	Lock(ctx context.Context) (pending string, unlock func() error, err error)
	// CheckHistory blocks new writes if older journals predate the member marker.
	CheckHistory(ctx context.Context) error
	Mark(ctx context.Context) error
	Clear(ctx context.Context, owner string) error
	Save(ctx context.Context, result Attempt) error
	Commands(deviceID string) apply.Journal
}

// ErrPersistenceUnknown reports a running configuration without a save or commit acknowledgement.
var ErrPersistenceUnknown = failure.Wrap(failure.CodeUnconfirmed, "deploy", errors.New("running state verified; persistence unconfirmed"))

// Deploy applies an explicitly confirmed review. Every accepted call gets a
// durable attempt, even when resolving credentials or opening a session fails.
func (d *Deployer) Deploy(ctx context.Context, req Request) (Attempt, error) {
	if d.prepare == nil {
		if err := CheckPlan(req.Plan); err != nil {
			return Attempt{}, err
		}
	}
	if req.Review == nil || !req.Confirm.Valid() || req.Confirm != req.Review.Digest() ||
		req.ConfirmScope != req.Review.ScopeDigest() || req.ConfirmScope != "" && (!req.ConfirmScope.Valid() || req.ConfirmScope == req.Confirm) {
		return Attempt{}, ErrReviewMismatch
	}
	return d.run(ctx, req, "")
}

// Verify observes the original physical target without sending commands.
// The original apply and its persistence evidence come from the journal.
// A new approval, a repetition or a verification cannot stand in for it.
func (d *Deployer) Verify(ctx context.Context, req Request, source string) (Attempt, error) {
	if source == "" {
		return Attempt{}, ErrReviewMismatch
	}
	return d.run(ctx, req, source)
}

func (d *Deployer) run(ctx context.Context, req Request, source string) (result Attempt, err error) {
	if err := d.validate(req); err != nil {
		return result, err
	}
	result = Attempt{Plan: string(req.Review.Digest()), Source: source, Operation: "apply", Status: "running"}
	if source != "" {
		result.Operation = "verify"
	}
	log, err := d.journal.Begin(ctx, result, req.Device.Mgmt.Unmap())
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, log.Close()) }()
	result.ID = log.ID()
	h := &attemptHistory{Executions: d.journal, log: log, result: &result}
	pending, unlock, lockErr := log.Lock(ctx)
	if lockErr != nil {
		err = h.finish(ctx, lockErr)
		return result, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	// A lock may become available in the same instant the caller stops
	// waiting. Never carry a cancelled admission into credentials or I/O.
	if err = ctx.Err(); err == nil {
		err = h.run(ctx, *d, req, pending)
	} else {
		err = failure.Wrap(failure.Primary(err), "deploy", err).Because("member_lock")
	}
	err = h.finish(ctx, err)
	return result, err
}

func (d *Deployer) validate(req Request) error {
	if err := validateTarget(req.Review, req.Device); err != nil {
		return err
	}
	if d.journal == nil || d.now == nil {
		return errors.New("deploy: durable journal and clock required")
	}
	return nil
}

func validateTarget(review Review, dev device.Device) error {
	if review == nil || !review.Digest().Valid() {
		return ErrReviewMismatch
	}
	if err := review.CheckModel(); err != nil {
		return err
	}
	if err := review.CheckTarget(dev); err != nil {
		return errors.Join(ErrReviewMismatch, err)
	}
	target, reviewed := normalizeTarget(dev), normalizeTarget(review.Target())
	if err := target.Validate(); err != nil || target.Platform == "" {
		return fmt.Errorf("deploy: target device needs an identity, address and platform: %w", errors.Join(err, failure.New(failure.CodeInvalid, "device")))
	}
	if reviewed.Mgmt != target.Mgmt || reviewed.Platform != target.Platform || reviewed.ID != firemon.ManagementID(reviewed.Mgmt) ||
		review.DeploymentProfile().Platform != target.Platform {
		return ErrReviewMismatch
	}
	return nil
}

type attemptHistory struct {
	Executions
	log      AttemptLog
	result   *Attempt
	marked   bool
	resolved bool
}

// SaveReceipt checkpoints the attempt before advertising its pending write.
// No command is permitted until all three durable writes have succeeded.
func (h *attemptHistory) SaveReceipt(ctx context.Context, r Receipt) error {
	r.Origin = h.result.ID
	result := *h.result
	result.Receipt = r
	if err := h.log.Save(ctx, result); err != nil {
		return err
	}
	if r.MayHaveWritten() && !h.marked {
		if err := h.log.Mark(ctx); err != nil {
			return err
		}
		h.marked = true
	}
	return h.Executions.SaveReceipt(ctx, r)
}

func (h *attemptHistory) Execution(plan, dev string) apply.Journal {
	return journals{h.log.Commands(dev), h.Executions.Execution(plan, dev)}
}

func (h *attemptHistory) run(ctx context.Context, d Deployer, req Request, pending string) error {
	r := h.result
	if pending != "" && pending != r.Source {
		// Return this approval's receipt when present. Never attach another
		// approval's command text to the current invocation.
		var priorErr error
		if r.Source == "" {
			r.Receipt, _, priorErr = PreviousReview(ctx, h, req.Review)
		}
		block := fmt.Errorf("%w on %s; verify execution %s", ErrUnconfirmedExecution, req.Device.ID, pending)
		return failure.Wrap(failure.CodeUnconfirmed, "deploy", errors.Join(block, priorErr))
	}
	var original Attempt
	at := d.now()
	if r.Source != "" {
		v, err := h.original(ctx, req.Review)
		if err != nil {
			return err
		}
		original = v
		at = req.Review.ReviewedAt()
	} else if prev, found, err := PreviousReview(ctx, h, req.Review); found || err != nil {
		r.Receipt = prev
		return err
	} else if err := h.log.CheckHistory(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.prepare != nil {
		setup, err := d.prepare(ctx, at)
		if err != nil {
			return err
		}
		d.open, d.guard, d.write = setup.Open, setup.Guard, setup.Writer
		req.Plan, req.Publication = setup.Plan, setup.Publication
		req.Unversioned, req.LiveVersion = setup.Unversioned, setup.LiveVersion
	}
	if err := req.Publication.check(req.Review); err != nil {
		return err
	}
	d.journal = h
	if r.Source != "" {
		return h.verify(ctx, &d, req, original)
	}
	var err error
	r.Receipt, err = d.apply(ctx, req)
	if !r.Previous {
		r.Origin = r.ID
	}
	return err
}

func (h *attemptHistory) original(ctx context.Context, review Review) (Attempt, error) {
	r := h.result
	a, err := h.Attempt(ctx, r.Source)
	if err != nil {
		return Attempt{}, err
	}
	if a.ID != r.Source || a.Plan != r.Plan || a.Operation != "apply" || a.Previous ||
		(a.Origin != "" && a.Origin != a.ID) || (a.ReviewDigest != "" && a.ReviewDigest != review.Digest()) {
		return Attempt{}, ErrReviewMismatch
	}
	if a.MayHaveWritten() && (a.ReviewDigest != review.Digest() || !MatchesRecord(review, a.Record)) {
		return Attempt{}, ErrReviewMismatch
	}
	return a, nil
}

func (h *attemptHistory) verify(ctx context.Context, d *Deployer, req Request, original Attempt) error {
	r := h.result
	j := h.log.Commands(req.Review.Target().ID)
	var err error
	r.Receipt, err = verify(ctx, d.open, d.guard, j, req, original.Receipt, d.now)
	switch r.Record.Observed {
	case req.Review.Expected():
		r.Observation = "expected"
	case req.Review.Baseline():
		r.Observation = "baseline"
	case "":
	default:
		r.Observation = "diverged"
	}
	if err != nil {
		return err
	}
	if r.Observation == "expected" && original.Persistence != Confirmed {
		return ErrPersistenceUnknown
	}
	if original.MayHaveWritten() {
		if err := h.Reconcile(ctx, original.Receipt, Reconciliation{Attempt: r.ID, Observed: r.Record.Observed}); err != nil {
			return err
		}
	}
	h.resolved = true
	if r.Observation == "baseline" {
		return failure.Wrap(failure.CodeUnconfirmed, "verify", ErrNotApplied)
	}
	return nil
}

func (h *attemptHistory) finish(ctx context.Context, outcome error) error {
	r := h.result
	r.Status = "complete"
	if outcome != nil {
		r.Status = "incomplete"
		r.Failure = failure.Primary(outcome)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if err := h.log.Save(ctx, *r); err != nil {
		return h.storageFailure(ctx, outcome, err)
	}
	var owner string
	switch {
	case h.resolved:
		owner = r.Source
	case h.marked && (!r.MayHaveWritten() || (r.Settled && r.Record.Status == apply.StatusVerified && r.Persistence == Confirmed && r.Readback == Confirmed && !r.ReportUnconfirmed)):
		owner = r.ID
	}
	if owner != "" {
		if err := h.log.Clear(ctx, owner); err != nil {
			return h.storageFailure(ctx, outcome, err)
		}
	}
	return outcome
}

// A local failure does not undo the physical result. Preserve its phases
// and the pending owner, and record the incomplete invocation if possible.
func (h *attemptHistory) storageFailure(ctx context.Context, outcome, cause error) error {
	h.result.Status, h.result.Failure = "incomplete", failure.CodeStorage
	err := h.log.Save(ctx, *h.result)
	return errors.Join(outcome, failure.Wrap(failure.CodeStorage, "deploy", errors.Join(cause, err)))
}

type journals [2]apply.Journal

func (j journals) Write(ctx context.Context, r apply.Record) error {
	if err := j[0].Write(ctx, r); err != nil {
		return err
	}
	return j[1].Write(ctx, r)
}
