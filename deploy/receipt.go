package deploy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/firemon"
)

// Review is an immutable, digest-checked artifact, such as a planfile.Document.
// Script includes device transaction boundaries for deployment and rollback.
type Review interface {
	ScopeDigest() evidence.Digest
	CheckModel() error
	CheckTarget(target device.Device) error
	RequiredPublication() (snapshot, environment string)
	ReviewedAt() time.Time
	DeploymentProfile() firemon.DeploymentProfile
	Target() device.Device
	Baseline() evidence.Digest
	Expected() evidence.Digest
	Digest() evidence.Digest
	RequireActive() bool
	Script() change.Script
}

// Session is the running configuration, driver persistence and HA evidence of
// one open device connection.
type Session interface {
	apply.Session[*firemon.Firewall]
	Device() device.Device
	Role(ctx context.Context) (firemon.HARole, error)
	Save(ctx context.Context) error
	CommitState() (candidate, attempted, confirmed bool)
	// Readback returns the immutable firewall, source bytes and observation time of the last successful Read.
	Readback() (*firemon.Firewall, string, time.Time)
}

// Phase describes the evidence available for one operational step.
type Phase string

// Phases distinguish a skipped step, an outstanding attempt and its outcome.
const (
	Skipped     Phase = "skipped"
	Pending     Phase = "pending"
	Partial     Phase = "partial"
	Confirmed   Phase = "confirmed"
	Unconfirmed Phase = "unconfirmed"
	Failed      Phase = "failed"
)

// Receipt retains the device result independently of the local snapshot update.
type Receipt struct {
	// Origin identifies the apply invocation whose physical progress this receipt records.
	Origin string `json:"apply_attempt,omitempty"`
	// Reconciliation is attached to the exact original receipt by its persistent reader.
	Reconciliation *Reconciliation `json:"reconciliation,omitempty"`
	NativeCommit   bool            `json:"native_commit,omitempty"`
	LiveVersion    string          `json:"live_version,omitempty"`
	// CandidateBatch means the executor buffers logical commands before one
	// device submission. Acked alone cannot establish their device outcome.
	CandidateBatch    bool            `json:"candidate_batch,omitempty"`
	CandidateIssue    string          `json:"candidate_issue,omitempty"`
	Record            apply.Record    `json:"execution"`
	Settled           bool            `json:"settled"`
	Previous          bool            `json:"previous,omitempty"`
	ReviewDigest      evidence.Digest `json:"review_digest,omitempty"`
	Role              firemon.HARole  `json:"ha_role,omitempty"`
	Writes            Phase           `json:"writes"`
	Readback          Phase           `json:"readback"`
	Persistence       Phase           `json:"persistence"`
	Snapshot          Phase           `json:"snapshot"`
	SnapshotName      string          `json:"snapshot_name,omitempty"`
	Environment       string          `json:"environment,omitempty"`
	Archive           Phase           `json:"archive,omitempty"`
	ObjectIndex       Phase           `json:"object_index,omitempty"`
	ObservedAt        time.Time       `json:"observed_at,omitzero"`
	ReportUnconfirmed bool            `json:"report_unconfirmed,omitempty"`
	Interrupted       bool            `json:"interrupted,omitempty"`
	// WindowExpired records a historical execution proof without claiming current access.
	WindowExpired bool `json:"window_expired,omitempty"`
}

// Reconciliation is a later read against the same approved policy and physical device.
type Reconciliation struct {
	Attempt  string          `json:"attempt"`
	Observed evidence.Digest `json:"observed"`
	// Recovery is derived from the independent read-only invocation on lookup.
	Recovery *Recovery `json:"recovery,omitempty"`
}

// Recovery records the local destinations successfully refreshed by a readback.
type Recovery struct {
	ObservedAt    time.Time `json:"observed_at,omitzero"`
	Snapshot      Phase     `json:"snapshot,omitempty"`
	Archive       Phase     `json:"archive,omitempty"`
	ObjectIndex   Phase     `json:"object_index,omitempty"`
	WindowExpired bool      `json:"window_expired,omitempty"`
}

func applyRecovery(r *Receipt, proof *Recovery) {
	if proof == nil {
		return
	}
	r.WindowExpired = proof.WindowExpired
	if proof.ObservedAt.IsZero() || proof.ObservedAt.Before(r.ObservedAt) || proof.ObservedAt.Before(r.Record.Finished) {
		return
	}
	if proof.Snapshot == Confirmed {
		r.Snapshot = Confirmed
	}
	if proof.Archive == Confirmed {
		r.Archive = Confirmed
	}
	if proof.ObjectIndex == Confirmed {
		r.ObjectIndex = Confirmed
	}
	r.ObservedAt = proof.ObservedAt
}

// MayHaveWritten reports evidence that a command could have reached the
// physical device. Candidate commands buffered locally are counted as
// skipped until the driver is about to submit the batch.
func (r Receipt) MayHaveWritten() bool {
	// A verification carries the original persistence phase for reporting.
	// Its observation is evidence of a read, even after an earlier save.
	if r.Record.Mode == apply.ModeDryRun && r.Writes == Skipped && !r.Record.Sent() {
		return false
	}
	if r.Record.Status == apply.StatusVerified || r.Record.Observed != "" ||
		r.Persistence == Pending || r.Persistence == Confirmed || r.Persistence == Unconfirmed {
		return true
	}
	if r.Writes == Skipped {
		return false
	}
	return r.Record.Sent() || r.Writes == Pending || r.Writes == Partial || r.Writes == Confirmed || r.Writes == Unconfirmed
}

// persisted checks each journaled line against the redacted script and
// requires its acknowledgements, verified readback and persistence evidence.
func (r Receipt) persisted(commands []change.Command, expected evidence.Digest, profile firemon.DeploymentProfile) bool {
	rec := r.Record
	if r.NativeCommit != (profile.CandidateBoundary != "") || profile.Platform != rec.Identity.Device.Platform {
		return false
	}
	if r.NativeCommit {
		if len(commands) < 2 || commands[len(commands)-1].Text != profile.CandidateBoundary {
			return false
		}
		commands = commands[len(commands)-1:]
	}
	return r.Settled && !r.ReportUnconfirmed && !rec.Unconfirmed && rec.Status == apply.StatusVerified &&
		(rec.Mode == apply.ModeExecute || rec.Mode == "") && r.Writes == Confirmed && rec.Pending == nil && rec.Acked > 0 && rec.Acked == len(commands) &&
		r.Readback == Confirmed && expected.Valid() && rec.Observed == expected && r.Persistence == Confirmed &&
		slices.EqualFunc(commands, rec.Commands, func(cmd change.Command, logged string) bool { return cmd.Display() == logged })
}

// Executions retains command progress and the receipt shared by repeated
// attempts on a device. Receipt returns found=false for an unknown execution.
type Executions interface {
	ReceiptReader
	Begin(ctx context.Context, initial Attempt, host netip.Addr) (AttemptLog, error)
	Attempt(ctx context.Context, id string) (Attempt, error)
	Reconcile(ctx context.Context, original Receipt, verification Reconciliation) error
	Execution(planID, deviceID string) apply.Journal
	SaveReceipt(ctx context.Context, r Receipt) error
}

// ReceiptReader looks up an execution without changing the device or its journal.
type ReceiptReader interface {
	Receipt(ctx context.Context, id apply.Identity) (r Receipt, found bool, err error)
}

// PreviousReview returns a prior physical write attempt for the reviewed
// script. A pending or unconfirmed execution returns its receipt and error.
// This read-only lookup can precede a live baseline read. Deploy repeats the
// check while holding the device lease before writing.
func PreviousReview(ctx context.Context, journal ReceiptReader, review Review) (Receipt, bool, error) {
	if review == nil || journal == nil || !review.Digest().Valid() {
		return Receipt{}, false, errors.New("deploy: journal and review required")
	}
	target, baseline, reviewed, wire := normalizeTarget(review.Target()), review.Baseline(), review.Digest(), review.Script().Commands
	expected := review.Expected()
	if err := target.Validate(); err != nil || target.Platform == "" || target.ID != firemon.ManagementID(target.Mgmt) || !baseline.Valid() || !expected.Valid() || !reviewed.Valid() || len(wire) == 0 {
		return Receipt{}, false, errors.New("deploy: previous review needs the physical target, baseline, expected configuration, script and digest")
	}
	cmds := digest(wire)
	id := apply.Identity{Device: target, PlanID: executionID(baseline, cmds), Baseline: baseline, PlanDigest: cmds}
	return previous(ctx, journal, id, reviewed, wire, expected, review.DeploymentProfile())
}

func previous(ctx context.Context, j ReceiptReader, id apply.Identity, review evidence.Digest, commands []change.Command, expected evidence.Digest, profile firemon.DeploymentProfile) (Receipt, bool, error) {
	r, found, err := j.Receipt(ctx, id)
	if err != nil || !found {
		return r, found, err
	}
	old := r.Record.Identity
	if old.PlanID != id.PlanID || old.PlanDigest != id.PlanDigest || old.Baseline != id.Baseline ||
		old.Device.Mgmt.Unmap() != id.Device.Mgmt || old.Device.Platform != id.Device.Platform {
		return Receipt{}, false, errors.New("deploy: journal identity differs from the requested execution")
	}
	if rec := r.Reconciliation; rec != nil && rec.Attempt != "" && rec.Observed == id.Baseline {
		return Receipt{}, false, nil // The original baseline was independently proved on this device.
	}
	if !r.MayHaveWritten() {
		return Receipt{}, false, nil
	}
	r.Previous = true
	if review != "" && r.ReviewDigest != review {
		return r, true, fmt.Errorf("%w: equivalent execution exists under another review", ErrReviewMismatch)
	}
	var outcome error
	if rec := r.Reconciliation; rec != nil && rec.Attempt != "" && rec.Observed == expected && r.Persistence == Confirmed {
		r.Readback, r.ReportUnconfirmed = Confirmed, false
		applyRecovery(&r, rec.Recovery)
	} else if !r.persisted(commands, expected, profile) {
		outcome = ErrUnconfirmedExecution
	}
	if r.Snapshot != Confirmed && (r.Snapshot != Skipped || r.SnapshotName != "") {
		outcome = errors.Join(outcome, ErrSnapshot)
	}
	if r.Environment != "" && r.Archive != Confirmed {
		outcome = errors.Join(outcome, ErrArchive)
	}
	if r.ObjectIndex != "" && r.ObjectIndex != Skipped && r.ObjectIndex != Confirmed {
		outcome = errors.Join(outcome, ErrObjectIndex)
	}
	return r, true, outcome
}

// Publication binds query sources to the physical member before deployment.
// Begin marks their previous generation pending before the first physical
// write. Each destination gets the same verified running configuration,
// observation time and distinct device persistence outcome. Verify also publishes
// an independent running-state observation under the same device lease.
type Publication struct {
	Name, Environment string
	Begin             func(context.Context, *firemon.Firewall, string, time.Time, time.Time) error
	Snapshot, Archive func(context.Context, *firemon.Firewall, string, time.Time, Phase) error
	// Index verifies that the published observation can serve the object catalog.
	Index func(context.Context, *firemon.Firewall, string, time.Time, Phase) error
}

// A reviewed source must participate in the pending-write protocol. A
// standalone review has no source and may opt in to publication.
func (p *Publication) check(review Review) error {
	snapshot, environment := review.RequiredPublication()
	if snapshot == "" && environment == "" {
		return nil
	}
	if p == nil || p.Begin == nil || p.Snapshot == nil || p.Name == "" {
		return fmt.Errorf("%w: missing publication for the reviewed source", ErrReviewMismatch)
	}
	if snapshot != "" && p.Name != snapshot || environment != "" && (p.Environment != environment || p.Archive == nil) {
		return fmt.Errorf("%w: publication differs from the reviewed source", ErrReviewMismatch)
	}
	return nil
}

// ErrUnconfirmedExecution reports an earlier attempt whose device outcome
// needs reconciliation before another execution can be considered.
var ErrUnconfirmedExecution = errors.New("deploy: previous execution needs reconciliation")

// ErrSnapshot reports a local refresh failure after the device operation.
var ErrSnapshot = errors.New("deploy: snapshot refresh failed")

// ErrArchive reports a failure publishing the observed bytes to an environment.
var ErrArchive = errors.New("deploy: environment archive refresh failed")

// ErrObjectIndex reports that the published observation could not serve the object catalog.
var ErrObjectIndex = errors.New("deploy: object index refresh failed")

// progress records device evidence alongside the durable netops command journal.
type progress struct {
	transport   *readSession
	store       Executions
	journal     apply.Journal
	receipt     *Receipt
	session     Session
	plan        *checkedPlan
	publication *Publication
	begun       bool
	// Local destination failures must not change the physical write outcome.
	pending       *pendingPublication
	checkpointErr error
}

func (p *progress) Write(ctx context.Context, record apply.Record) error {
	r := p.receipt
	r.Record = record
	if p.session == nil {
		// Planning and settlement surround the session lifetime. Neither can
		// query session state, and both must retain the native attempt ID.
		// Publish the settled receipt only once its command journal is
		// durable. Finalize handles either failure as a journal failure.
		if err := p.journal.Write(ctx, record); err != nil {
			return err
		}
		return p.store.SaveReceipt(ctx, *r)
	}
	switch {
	case r.CandidateBatch:
		phase, err := p.candidatePhase(ctx, record)
		r.Writes, r.Persistence = phase, phase
		if err != nil {
			return err
		}
	case record.Pending != nil && record.Status == apply.StatusUncertain:
		r.Writes = Unconfirmed
	case record.Pending != nil:
		r.Writes = Pending
	case len(record.Commands) > 0 && record.Acked == len(record.Commands):
		r.Writes = Confirmed
	case record.Acked > 0:
		r.Writes = Partial
	default:
		// The intent journal can fail before the first physical write.
		r.Writes = Skipped
	}

	switch {
	case record.Observed != "":
		r.Readback = Confirmed
		_, _, r.ObservedAt = p.session.Readback()
	case record.Stage == apply.StageVerify:
		r.Readback = Unconfirmed
	}
	// The device will only receive this command after Write returns nil.
	// Persist both journals before invalidating a previously observed snapshot.
	if err := p.store.SaveReceipt(ctx, *r); err != nil {
		return err
	}
	if err := p.journal.Write(ctx, record); err != nil {
		return err
	}
	if !p.begun && p.publication != nil && r.Writes == Pending && record.Pending != nil && record.Status == apply.StatusExecuting {
		p.begun = true
		if p.publication.Snapshot != nil {
			r.Snapshot = Pending
		}
		if p.publication.Archive != nil {
			r.Archive = Pending
		}
		if p.publication.Index != nil {
			r.ObjectIndex = Pending
		}
		if p.publication.Begin != nil {
			fw, raw, observed := p.session.Readback()
			if err := p.publication.Begin(ctx, fw, raw, observed, p.plan.now().UTC()); err != nil {
				return fmt.Errorf("%w: marking current configuration pending: %w", ErrSnapshot, err)
			}
		}
	}
	return nil
}

// Before journaling the intent to submit the local batch, recheck the running
// configuration and live HA role under the candidate lock.
func (p *progress) candidatePhase(ctx context.Context, record apply.Record) (Phase, error) {
	switch {
	case p.transport.commitConfirmed:
		return Confirmed, nil
	case p.transport.commitAttempted:
		return Unconfirmed, nil
	case record.Pending == nil || *record.Pending != len(record.Commands)-1:
		return Skipped, nil
	case record.Status != apply.StatusExecuting:
		return Pending, nil
	}
	if err := p.transport.transaction.CheckClean(ctx); err != nil {
		p.transport.candidateIssue = failure.Reason(err)
		return Skipped, err
	}
	cfg, err := p.transport.Read(ctx)
	if err != nil {
		return Skipped, err
	}
	if _, err := p.plan.Precheck(cfg); err != nil {
		return Skipped, err
	}
	return Pending, nil
}

func (p *progress) active(ctx context.Context, target device.Device, requireActive bool) error {
	actual := normalizeTarget(p.session.Device())
	if target.ID != actual.ID || target.Mgmt != actual.Mgmt || target.Platform != actual.Platform {
		return errors.New("deploy: open session belongs to a different device")
	}
	role, err := p.session.Role(ctx)
	p.receipt.Role = role
	if err != nil {
		return err
	}
	if role == firemon.HARoleStandby || (requireActive && role != firemon.HARoleActive) {
		return errors.New("deploy: target is not confirmed active")
	}
	return nil
}

func (p *progress) save(ctx context.Context, target device.Device, requireActive bool) error {
	r := p.receipt
	if r.Persistence == Confirmed {
		return nil // The driver already confirmed the candidate commit.
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A member can lose its active role while commands run. A verified
	// readback still describes the running state, but does not authorize save.
	if err := p.active(ctx, target, requireActive); err != nil {
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: checking the target before save", err)
	}
	r.Persistence = Pending
	if err := p.store.SaveReceipt(ctx, *r); err != nil {
		r.Persistence = Failed
		return failure.Wrap(failure.CodeStorage, "deploy: persisting save intent", err)
	}
	if err := ctx.Err(); err != nil {
		r.Persistence = Skipped
		return err
	}
	if err := p.session.Save(ctx); err != nil {
		r.Persistence = Unconfirmed
		return failure.Wrap(failure.CodeUnconfirmed, "deploy: persisting the running configuration", err)
	}
	r.Persistence = Confirmed
	// Attempt.Save now journals this receipt and the acknowledgement
	// together, before final settlement and independently of cancellation.
	return nil
}

// Capture the immutable readback while the connection is borrowed. Shared
// evidence becomes eligible for publication only after the session closes.
type pendingPublication struct {
	fw          *firemon.Firewall
	raw         string
	at          time.Time
	persistence Phase
}

func (p *progress) stagePublication(persistence Phase) {
	if p.publication != nil {
		fw, raw, at := p.session.Readback()
		p.pending = &pendingPublication{fw, raw, at, persistence}
	}
}

func (p *progress) publish(ctx context.Context, closeErr error) error {
	if p.pending == nil {
		return nil
	}
	r := p.receipt
	fw, raw, at, persistence := p.pending.fw, p.pending.raw, p.pending.at, p.pending.persistence
	write := func(phase *Phase, cause error, publish func(context.Context, *firemon.Firewall, string, time.Time, Phase) error) error {
		if publish == nil {
			return nil
		}
		if fw == nil || fw != p.plan.observed || raw == "" || at.IsZero() {
			*phase = Failed
			return fmt.Errorf("%w: missing verified configuration observation", cause)
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		var err error
		if errors.Is(cause, ErrArchive) && closeErr != nil {
			// An interrupted session may retain local diagnostic evidence,
			// but it must not replace the shared verified configuration.
			err = closeErr
		} else {
			err = publish(pctx, fw, raw, at, persistence)
		}
		if err != nil {
			*phase = Failed
			err = fmt.Errorf("%w: %w", cause, err)
		} else {
			*phase = Confirmed
		}
		// One destination can succeed before the other fails or the process
		// stops. Checkpoint each outcome. Settlement retries this checkpoint.
		if p.store != nil {
			if saveErr := p.store.SaveReceipt(pctx, *r); saveErr != nil {
				p.checkpointErr = errors.Join(p.checkpointErr, failure.Wrap(failure.CodeStorage, "deploy: publication checkpoint", saveErr))
			}
		}
		return err
	}
	err := errors.Join(write(&r.Snapshot, ErrSnapshot, p.publication.Snapshot), write(&r.Archive, ErrArchive, p.publication.Archive))
	if p.publication.Index == nil {
		return err
	}
	if p.publication.Snapshot != nil && r.Snapshot != Confirmed || p.publication.Archive != nil && r.Archive != Confirmed {
		r.ObjectIndex = Unconfirmed
		return errors.Join(err, ErrObjectIndex)
	}
	return errors.Join(err, write(&r.ObjectIndex, ErrObjectIndex, p.publication.Index))
}

// MatchesRecord checks the physical command journal against the portable approval.
func MatchesRecord(review Review, rec apply.Record) bool {
	if review == nil || !review.Digest().Valid() {
		return false
	}
	id := rec.Identity
	cmds := digest(review.Script().Commands)
	to := review.Target()
	return id.PlanID == executionID(review.Baseline(), cmds) && id.PlanDigest == cmds && id.Baseline == review.Baseline() &&
		id.Device.Mgmt.Unmap() == to.Mgmt && id.Device.Platform == to.Platform
}
