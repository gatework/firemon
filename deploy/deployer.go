package deploy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// Deployment check failures.
var (
	// ErrDrift reports a device whose configuration changed since design.
	ErrDrift = errors.New("deploy: running configuration differs from the plan baseline")
	// ErrNotApplied reports a readback that still needs changes.
	ErrNotApplied = errors.New("deploy: readback still needs changes")
	// ErrUnexpectedReadback reports a readback that differs from the
	// configuration the plan predicts, for example after a device-side merge.
	ErrUnexpectedReadback = errors.New("deploy: readback differs from the planned configuration")
	// ErrNothingToDeploy reports a plan without changes or not verified.
	ErrNothingToDeploy = errors.New("deploy: plan has no verified changes")
	// ErrIncompletePlan reports a proof that covers only part of the request.
	ErrIncompletePlan = errors.New("deploy: request has unresolved or conflicting traffic")
	// ErrReviewMismatch reports a target, baseline or script that differs from the reviewed artifact.
	ErrReviewMismatch = errors.New("deploy: deployment differs from the reviewed artifact")
)

// Opener lends one device session that reads parsed configurations and
// writes commands. It reports the operation and close errors separately.
type Opener func(ctx context.Context, run func(context.Context, Session) error) (opErr, closeErr error)

// Writer renders a plan into its device commands and rollback, including
// transaction boundaries. Deploy compares both sequences with any review.
type Writer interface {
	Script(plan *design.Plan) (change.Script, error)
}

// WriterFunc adapts a function to Writer.
type WriterFunc func(plan *design.Plan) (change.Script, error)

// Script implements Writer.
func (f WriterFunc) Script(plan *design.Plan) (change.Script, error) { return f(plan) }

// Options configures a Deployer.
type Options struct {
	// Writer renders plans into device commands; it is required.
	Writer Writer
	// Journal records every state transition; it is required.
	Journal Executions
	// Now supplies the instant schedules are evaluated at during checks.
	Now func() time.Time
	// Guard must lease the physical device and may also authorize the actor.
	Guard Guard
}

// Deployer applies plans through one opener.
type Deployer struct {
	prepare Prepare
	open    Opener
	write   Writer
	journal Executions
	now     func() time.Time
	guard   Guard
}

// New returns a deployer.
func New(open Opener, opts Options) *Deployer {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Deployer{open: open, write: opts.Writer, journal: opts.Journal, now: now, guard: opts.Guard}
}

// Preparation supplies the live resources of a stored approval. Its device
// and review remain fixed by the original Request.
type Preparation struct {
	Plan        *design.Plan
	Open        Opener
	Guard       Guard
	Writer      Writer
	Publication *Publication
	Unversioned bool
	LiveVersion string
}

// Prepare resolves a stored model and connection only after the physical
// history check. The replay time is the original review time for verification.
type Prepare func(ctx context.Context, at time.Time) (Preparation, error)

// NewDeferred uses the same journal and safety checks as New for a plan
// that must be replayed at invocation time. A previously settled request
// can be answered before loading credentials or fetching a portable model.
func NewDeferred(journal Executions, now func() time.Time, prepare Prepare) *Deployer {
	d := New(nil, Options{Journal: journal, Now: now})
	d.prepare = prepare
	return d
}

// Request binds one approved change to the authorized inventory identity.
// For NewDeferred the preparation supplies the plan and observation settings.
type Request struct {
	Plan   *design.Plan
	Device device.Device
	Review Review
	// Confirm is the digest explicitly authorized by the caller for this write.
	Confirm evidence.Digest
	// ConfirmScope independently acknowledges the verified subset of an incomplete order.
	ConfirmScope evidence.Digest
	Publication  *Publication
	// Unversioned permits a set-format baseline without system metadata.
	Unversioned bool
	// LiveVersion pins a software version observed while loading a portable baseline.
	LiveVersion string
}

// CheckPlan reports whether plan proves the whole work order and can be sent.
func CheckPlan(plan *design.Plan) error {
	if plan.Ready() {
		return nil
	}
	if plan == nil {
		return ErrNothingToDeploy
	}
	if len(plan.Unknown) != 0 || len(plan.Conflicts) != 0 || plan.Status == design.StatusConflict || plan.Status == design.StatusIndeterminate {
		return ErrIncompletePlan
	}
	if plan.Kind != design.PlanKindAccess && plan.Kind != design.PlanKindCleanup {
		return fmt.Errorf("deploy: %s plans are not deployed", plan.Kind)
	}
	return ErrNothingToDeploy
}

func (d *Deployer) apply(ctx context.Context, req Request) (Receipt, error) {
	if err := CheckPlan(req.Plan); err != nil {
		return Receipt{}, err
	}
	if d.write == nil || d.open == nil {
		return Receipt{}, errors.New("deploy: opener and writer required")
	}
	req.Device = normalizeTarget(req.Device)
	script, err := d.write.Script(req.Plan)
	if err != nil {
		return Receipt{}, fmt.Errorf("deploy: render: %w", err)
	}
	if len(script.Commands) == 0 {
		return Receipt{}, ErrNothingToDeploy
	}
	p, err := newCheckedPlan(req, script, d.now)
	if err != nil {
		return Receipt{}, err
	}
	var receipt Receipt
	err = d.guard.withDevice(ctx, req.Device, p.meta.ID, func(ctx context.Context) error {
		var runErr error
		receipt, runErr = d.execute(ctx, req, p)
		return runErr
	})
	if err != nil && receipt.Record.Status == "" {
		receipt = Receipt{Writes: Skipped, Readback: Skipped, Persistence: Skipped, Snapshot: Skipped,
			Record: apply.Record{Identity: apply.Identity{PlanID: p.meta.ID, Device: p.target, Baseline: p.Baseline()},
				Status: apply.StatusFailed, Failure: failure.Primary(err), Stage: apply.StagePrecheck}}
	}
	return receipt, err
}

func (d *Deployer) execute(ctx context.Context, req Request, p *checkedPlan) (Receipt, error) {
	id := apply.Identity{PlanID: p.meta.ID, Device: p.target.Clone(), PlanDigest: p.digest, Baseline: p.Baseline()}
	if prev, found, err := previous(ctx, d.journal, id, p.reviewDigest, p.commands, p.expected, p.profile); found || err != nil {
		return prev, err
	}
	r := Receipt{
		Record: apply.Record{Identity: id}, ReviewDigest: p.reviewDigest, LiveVersion: req.LiveVersion,
		Writes: Skipped, Readback: Skipped, Persistence: Skipped, Snapshot: Skipped,
	}
	if pub := req.Publication; pub != nil {
		r.SnapshotName, r.Environment, r.Archive = pub.Name, pub.Environment, Skipped
	}
	journal := d.journal.Execution(p.meta.ID, p.target.ID)
	p.nativeCommit = p.profile.CandidateBoundary != ""
	step := &progress{store: d.journal, journal: journal, receipt: &r, plan: p, publication: req.Publication}
	attempt, err := apply.Begin(ctx, apply.Request[*firemon.Firewall]{Mode: apply.ModeExecute, Plan: p, Journal: step, Now: d.now})
	if err != nil {
		return r, err
	}
	opErr := ctx.Err()
	var closeErr error
	if opErr == nil {
		opErr, closeErr = d.open(ctx, func(ctx context.Context, s Session) error {
			step.session = s
			return d.runSession(ctx, req, step, attempt)
		})
	}
	stage := apply.StageOpen
	if step.session != nil {
		stage = apply.StagePrecheck
	}
	step.session = nil
	publicationErr := step.publish(ctx, closeErr)
	opErr = errors.Join(opErr, step.checkpointErr)
	r.ReportUnconfirmed = r.ReportUnconfirmed || closeErr != nil
	r.Interrupted = failure.Cancelled(opErr)
	r.Settled = true
	r.Record, err = attempt.Finalize(ctx, stage, opErr, closeErr)
	r.ReportUnconfirmed = r.ReportUnconfirmed || r.Record.Unconfirmed
	return r, errors.Join(err, publicationErr)
}

func (d *Deployer) runSession(ctx context.Context, req Request, step *progress, attempt *apply.Attempt[*firemon.Firewall]) (runErr error) {
	p, r := step.plan, step.receipt
	p.checkTarget = func(fw *firemon.Firewall, haEnabled bool) error {
		if err := p.plan.VerifyBeforeContext(ctx, fw, p.now()); err != nil {
			return failure.Wrap(failure.CodeDrifted, "deploy", err)
		}
		p.requireActive = p.requireActive || haEnabled
		return step.active(ctx, req.Device, p.requireActive)
	}
	p.verifyResult = func(fw *firemon.Firewall) error { return p.plan.VerifyResultContext(ctx, fw, p.now()) }
	transport, err := p.transport(step.session, req.Unversioned, r)
	if err != nil {
		return err
	}
	step.transport = transport
	defer func() {
		if r.CandidateBatch {
			r.CandidateIssue = cmp.Or(transport.candidateIssue, failure.Reason(runErr))
		}
		if err := transport.closeCandidate(ctx); err != nil {
			r.ReportUnconfirmed = true
			r.CandidateIssue = failure.Reason(err)
			runErr = errors.Join(runErr, err)
		}
	}()
	if transport.candidateBody != nil {
		if err := step.active(ctx, req.Device, p.requireActive); err != nil {
			return err
		}
		if err := p.guardCandidate(ctx, transport); err != nil {
			return err
		}
	}
	rec, err := attempt.Execute(ctx, transport)
	step.recordResult(rec)
	if p.verified == transport.normalized {
		p.observed = transport.raw
	}
	if p.verified == nil {
		if r.Snapshot == Pending {
			r.Snapshot = Unconfirmed
		}
		if r.Archive == Pending {
			r.Archive = Unconfirmed
		}
		if r.ObjectIndex == Pending {
			r.ObjectIndex = Unconfirmed
		}
		return err
	}
	if err == nil && !r.CandidateBatch && r.Persistence != Confirmed {
		err = attempt.Save(ctx, func(ctx context.Context) error { return step.save(ctx, req.Device, p.requireActive) })
	}
	// The verified running state is observed independently of a startup
	// save or the local journal checkpoint. Publish it even if either failed.
	step.stagePublication(r.Persistence)
	return err
}

func (p *progress) recordResult(rec apply.Record) {
	r := p.receipt
	r.Record = rec
	if !rec.Sent() {
		r.Writes = Skipped
		if r.CandidateBatch {
			r.Persistence = Skipped
		}
	} else if rec.Pending != nil {
		r.Writes = Unconfirmed
		if r.CandidateBatch {
			switch {
			case !p.transport.commitAttempted:
				r.Writes, r.Persistence = Skipped, Skipped
			case p.transport.commitConfirmed:
				r.Writes, r.Persistence = Confirmed, Confirmed
			default:
				r.Persistence = Unconfirmed
			}
		}
	}
	if rec.Stage == apply.StageVerify {
		r.Readback = Unconfirmed
	}
}

// checkedPlan adapts a design plan to apply.Plan.
type checkedPlan struct {
	plan          *design.Plan
	verified      *firemon.Firewall
	observed      *firemon.Firewall
	meta          change.Meta
	target        device.Device
	baseline      evidence.Digest
	expected      evidence.Digest
	commands      []change.Command
	digest        evidence.Digest
	reviewDigest  evidence.Digest
	nativeCommit  bool
	profile       firemon.DeploymentProfile
	requireActive bool
	now           func() time.Time
	checkTarget   func(*firemon.Firewall, bool) error
	verifyResult  func(*firemon.Firewall) error
}

func newCheckedPlan(req Request, script change.Script, now func() time.Time) (*checkedPlan, error) {
	p := &checkedPlan{plan: req.Plan, target: req.Device.Clone(), baseline: fingerprint(req.Plan.Baseline),
		expected: evidence.Digest(req.Plan.ExpectedFingerprint()), now: now}
	// Authorization uses the supplied inventory identity. The lease, command
	// journal and receipt identify the physical member across inventory aliases.
	p.target.ID = firemon.ManagementID(p.target.Mgmt)
	if review := req.Review; review != nil {
		target, original := normalizeTarget(review.Target()), review.Script()
		p.reviewDigest, p.requireActive = review.Digest(), review.RequireActive()
		p.profile = review.DeploymentProfile()
		if target.ID != p.target.ID || target.Mgmt != p.target.Mgmt || target.Platform != p.target.Platform || p.profile.Platform != target.Platform ||
			!p.reviewDigest.Valid() || review.Baseline() != p.Baseline() || !p.expected.Valid() || review.Expected() != p.expected ||
			!slices.Equal(original.Commands, script.Commands) || !slices.Equal(original.Rollback, script.Rollback) {
			return nil, ErrReviewMismatch
		}
		script = original
	}
	p.commands = slices.Clone(script.Commands)
	p.digest = digest(p.commands)
	p.meta = change.Meta{ID: executionID(p.Baseline(), p.digest), Reason: req.Plan.Intent.Name, Created: now().UTC()}
	for _, c := range slices.Concat(script.Commands, script.Rollback) {
		if strings.TrimSpace(c.Text) == "" || strings.ContainsAny(c.Text, "\r\n\x00") {
			return nil, errors.New("deploy: each forward and rollback command must be one nonempty line")
		}
	}
	return p, nil
}

// Meta implements apply.Plan.
func (p *checkedPlan) Meta() change.Meta { return p.meta }

// Target implements apply.Plan.
func (p *checkedPlan) Target() device.Device { return p.target.Clone() }

// Baseline implements apply.Plan: the fingerprint the plan was designed on.
func (p *checkedPlan) Baseline() evidence.Digest { return p.baseline }

// Digest implements apply.Plan.
func (p *checkedPlan) Digest() (evidence.Digest, error) { return p.digest, nil }

func executionID(baseline, commands evidence.Digest) string {
	d := evidence.NewHasher("firemon/deployment/v1").String("baseline", string(baseline)).String("commands", string(commands)).Sum()
	return "firemon-" + string(d)
}

// Keep inventory aliases available to authorization and normalize equivalent
// address spellings to the physical ID accepted by the connector.
func normalizeTarget(d device.Device) device.Device {
	d = d.Normalize()
	if ip, err := netip.ParseAddr(d.ID); err == nil && ip.Unmap() == d.Mgmt {
		d.ID = firemon.ManagementID(d.Mgmt)
	}
	return d
}

// Commands implements apply.Plan.
func (p *checkedPlan) Commands() []change.Command {
	if p.nativeCommit {
		return slices.Clone(p.commands[len(p.commands)-1:])
	}
	return slices.Clone(p.commands)
}

// Precheck implements apply.Plan: the device must still be the baseline.
func (p *checkedPlan) Precheck(fw *firemon.Firewall) (change.Readiness, error) {
	if err := p.checkConfig(fw); err != nil {
		return 0, err
	}
	if err := p.checkTarget(fw, fw.HAEnabled()); err != nil {
		return 0, err
	}
	return change.Ready, nil
}

// Verify implements apply.Plan: the readback must be exactly the baseline
// with the plan applied, and planning the intent on it must need no change.
func (p *checkedPlan) Verify(_, fw *firemon.Firewall) (evidence.Digest, error) {
	if fw == nil {
		return "", firemon.ErrInvalidConfig
	}
	// Precheck already applied the changes to the live baseline and proved
	// that the resulting configuration matches the expected fingerprint.
	if evidence.Digest(fw.Fingerprint()) != p.expected {
		return "", failure.Wrap(failure.CodeUnconfirmed, "deploy", ErrUnexpectedReadback)
	}
	if err := p.verifyResult(fw); err != nil {
		return "", failure.Wrap(failure.CodeUnconfirmed, "deploy", fmt.Errorf("%w: %w", ErrNotApplied, err))
	}
	p.verified = fw
	return fingerprint(fw.Fingerprint()), nil
}

// A read-only namespace and baseline check still applies to transports that
// do not support candidate writes.
func (p *checkedPlan) guardCandidate(ctx context.Context, s *readSession) error {
	if _, ok := s.Session.(GuardedCandidateSession); !ok {
		fw, err := s.Read(ctx)
		if err != nil {
			return err
		}
		if err := p.checkConfig(fw); err != nil {
			return err
		}
	}
	return s.lockCandidate(ctx)
}

func (p *checkedPlan) checkConfig(fw *firemon.Firewall) error {
	if fw == nil {
		return firemon.ErrInvalidConfig
	}
	if fw.Vendor().PlatformKey() != p.target.Platform {
		return failure.New(failure.CodeInvalid, "deploy: running configuration belongs to a different platform")
	}
	if fw.Fingerprint() != p.plan.Baseline {
		return failure.Wrap(failure.CodeDrifted, "deploy", ErrDrift)
	}
	if fw.VirtualSystem() != "" {
		return failure.New(failure.CodeInvalid, "deploy: change commands require the default virtual system")
	}
	return nil
}

// fingerprint returns a firemon fingerprint as a digest, hashing it when it
// is not already a hex SHA-256.
func fingerprint(fp string) evidence.Digest {
	if d := evidence.Digest(fp); d.Valid() {
		return d
	}
	return evidence.DigestString(fp)
}

func digest(commands []change.Command) evidence.Digest {
	lines := make([]string, len(commands))
	for i, cmd := range commands {
		lines[i] = cmd.Text
	}
	return evidence.DigestString(strings.Join(lines, "\n"))
}
