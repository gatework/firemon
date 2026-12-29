package deploy_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/failure"
	netjournal "github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/traffic"
)

func issueForTest(t *testing.T, root string, vendor firemon.Vendor, raw string, plan *design.Plan) (*filestore.StoredPlan, *firemon.Firewall) {
	t.Helper()
	return issueWithBinding(t, root, vendor, raw, plan, planfile.Binding{Target: labDevice, TimeZone: "UTC", SSHPort: 22})
}

func issueWithBinding(t *testing.T, root string, vendor firemon.Vendor, raw string, plan *design.Plan, b planfile.Binding) (*filestore.StoredPlan, *firemon.Firewall) {
	t.Helper()
	p, err := bootstrap.Lookup(vendor, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := p.ParseContext(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Target.Platform = vendor.PlatformKey()
	e, err := planfile.SealBoundContext(t.Context(), fw, p, plan, change.Meta{Created: now}, false, b)
	if err != nil {
		t.Fatal(err)
	}
	rawEnvelope, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(rawEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := testJournals(t, root).StorePlan(t.Context(), doc, b, cfg); err != nil {
		t.Fatal(err)
	}
	stored, err := filestore.LoadPlan(t.Context(), root, string(doc.Digest()))
	if err != nil {
		t.Fatal(err)
	}
	return stored, fw
}

func TestPersistedAttemptsReconcileOnlyOriginalWrite(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, _ := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	d := &device{text: raw, saveErr: errors.New("save acknowledgement lost")}
	guard := testGuard(t)
	var opens, refreshes int
	var seen deploy.Phase
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		opens++
		return d.open, guard, &deploy.Publication{Name: "lab", Snapshot: func(_ context.Context, fw *firemon.Firewall, raw string, at time.Time, phase deploy.Phase) error {
			if fw != d.fw || raw != d.text || !at.Equal(now) {
				t.Fatal("verification published a different physical read")
			}
			refreshes++
			seen = phase
			return nil
		}}, nil
	}
	run := func(source string) (deploy.Attempt, error) {
		return workflow.RunChange(t.Context(), testJournals(t, root), p, source, p.Document.Digest(), "", connect, func() time.Time { return now })
	}
	failed, err := run("")
	if err == nil || failed.ID == "" || failed.Persistence != deploy.Unconfirmed || failed.Readback != deploy.Confirmed || refreshes != 1 {
		t.Fatal(failed, err)
	}
	writes, saves := len(d.writes), d.saves
	blocked, err := run("")
	if failure.Primary(err) != failure.CodeUnconfirmed || blocked.ID == failed.ID || opens != 1 {
		t.Fatal(blocked, err)
	}
	if _, err := run(blocked.ID); failure.Primary(err) != failure.CodeUnconfirmed || opens != 1 {
		t.Fatal("different attempt cleared the original", err)
	}
	check, err := run(failed.ID)
	if !errors.Is(err, deploy.ErrPersistenceUnknown) || check.Record.Mode != apply.ModeDryRun || check.Observation != "expected" || check.ID == failed.ID || check.Source != failed.ID || check.Record.Sent() || len(d.writes) != writes || d.saves != saves {
		t.Fatal(check, err)
	}
	// An unrelated running model must keep the original write barrier.
	d.text = raw + "\nhostname unexpected\n"
	drift, err := run(failed.ID)
	if !errors.Is(err, deploy.ErrUnexpectedReadback) || drift.Observation != "diverged" || refreshes != 3 || seen != deploy.Unconfirmed {
		t.Fatal(drift, err)
	}
	d.text = raw
	baseline, err := run(failed.ID)
	if !errors.Is(err, deploy.ErrNotApplied) || baseline.Observation != "baseline" || len(d.writes) != writes || d.saves != saves {
		t.Fatal(baseline, err)
	}
	saved, loadErr := workflow.ShowAttempt(t.Context(), root, baseline.ID)
	if loadErr != nil || saved.Failure != failure.CodeUnconfirmed || failure.Primary(err) != saved.Failure {
		t.Fatalf("verified baseline: stored failure=%q, load=%v, result=%v", saved.Failure, loadErr, err)
	}
	d.saveErr = nil
	retry, err := run("")
	if err != nil || retry.Previous || retry.ID == failed.ID || retry.Persistence != deploy.Confirmed || refreshes != 5 {
		t.Fatal(retry, err)
	}
	before := opens
	repeat, err := run("")
	if err != nil || !repeat.Previous || repeat.Origin != retry.ID || repeat.ID == retry.ID || opens != before || refreshes != 5 {
		t.Fatal(repeat, err)
	}
	confirmed, err := run(retry.ID)
	if err != nil || confirmed.Observation != "expected" || confirmed.Record.Sent() || confirmed.Persistence != deploy.Confirmed || refreshes != 6 || seen != deploy.Confirmed {
		t.Fatal(confirmed, err)
	}
	original, err := workflow.ShowAttempt(t.Context(), root, failed.ID)
	if err != nil || original.Persistence != deploy.Unconfirmed || original.ID != failed.ID {
		t.Fatal(original, err)
	}
	a, err := netjournal.OpenAttempt(t.Context(), root, confirmed.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	rec, err := a.Record(t.Context(), a.Plan, p.Document.Target().ID)
	if err != nil || rec.Mode != apply.ModeDryRun || rec.Observed != p.Document.Expected() || rec.Sent() {
		t.Fatal(rec, err)
	}
}

type candidateBatch struct {
	*device
	cfg, after *firemon.Config
	calls      int
	lines      []string
	readErr    error
	lockErr    error
	cleanErr   error
	closeErr   error
	locked     bool
	checked    bool
	closed     int
}

func (s *candidateBatch) Read(context.Context) (*firemon.Firewall, error) {
	if s.calls > 0 && s.readErr != nil {
		return nil, s.readErr
	}
	return firemon.Compile(s.cfg.Clone())
}
func (s *candidateBatch) Write(context.Context, change.Command) error {
	return errors.New("unexpected per-line candidate acknowledgement")
}

func (s *candidateBatch) LockCandidate(_ context.Context, body []change.Command) (deploy.CandidateTransaction, error) {
	if s.lockErr != nil {
		return nil, s.lockErr
	}
	s.locked, s.checked = true, false
	for _, cmd := range body {
		s.lines = append(s.lines, cmd.Text)
	}
	return s, nil
}

func (s *candidateBatch) CheckClean(context.Context) error {
	if !s.locked {
		return errors.New("candidate inspected without isolation")
	}
	s.checked = s.cleanErr == nil
	return s.cleanErr
}

func (s *candidateBatch) Close(ctx context.Context) error {
	s.closed++
	s.locked = false
	return errors.Join(ctx.Err(), s.closeErr)
}

func (s *candidateBatch) Commit(context.Context) error {
	if !s.locked || !s.checked {
		return errors.New("unisolated or unchecked submission")
	}
	s.calls++
	s.cfg = s.after.Clone()
	return nil
}
func (s *candidateBatch) CommitState() (bool, bool, bool) { return true, s.calls != 0, s.calls != 0 }

func nativeFixture(t *testing.T, root string) (*filestore.StoredPlan, *candidateBatch) {
	t.Helper()
	raw, err := os.ReadFile("../vendors/paloalto/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	pl, err := bootstrap.Lookup(firemon.VendorPaloAlto, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pl.ParseContext(t.Context(), string(raw))
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{Name: "recovery", Service: traffic.AnyService(), Applications: []string{"ssh"}}
	in.Src, _ = traffic.ParseAddressSet("10.0.7.1")
	in.Dst, _ = traffic.ParseAddressSet("172.16.0.40")
	plan, err := design.New(fw, design.Options{Now: func() time.Time { return now }, Naming: pl.Naming, Capabilities: pl.Capabilities}).PlanContext(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := issueForTest(t, root, pl.Vendor, string(raw), plan)
	expected, err := plan.ApplyTo(fw)
	if err != nil {
		t.Fatal(err)
	}
	s := &candidateBatch{device: &device{identity: p.Target, role: firemon.HARoleActive}, cfg: cfg.Clone(), after: expected.Config()}
	if cfg.Version == "" {
		s.cfg.Version, s.after.Version = "10.2.1", "10.2.1"
	}
	return p, s
}

func TestNativeCommitRequiresDeviceIsolation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	p, s := nativeFixture(t, root)
	legacy := struct{ deploy.Session }{Session: s}
	guard := testGuard(t)
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
			return run(ctx, legacy), nil
		}, guard, nil, nil
	}
	r, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, func() time.Time { return now })
	if failure.Primary(err) != failure.CodeUnsupported || s.calls != 0 || r.Record.Sent() || r.Writes != deploy.Skipped {
		t.Fatalf("unisolated candidate reached submission: writes %s, commits %d, err %v", r.Writes, s.calls, err)
	}
}

func TestNativeCommitRejectsBusyOrDirtyCandidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name              string
		lockErr, cleanErr error
		wantCode          failure.Code
		wantRelease       int
	}{
		{name: "owned by another administrator", lockErr: failure.New(failure.CodeLocked, "candidate"), wantCode: failure.CodeLocked},
		{name: "uncommitted changes", cleanErr: failure.New(failure.CodeBusy, "candidate"), wantCode: failure.CodeBusy, wantRelease: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			p, s := nativeFixture(t, root)
			s.lockErr, s.cleanErr = tc.lockErr, tc.cleanErr
			guard := testGuard(t)
			connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
				return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
					return run(ctx, s), nil
				}, guard, nil, nil
			}
			r, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, func() time.Time { return now })
			if failure.Primary(err) != tc.wantCode || s.closed != tc.wantRelease || s.calls != 0 || r.Record.Sent() || r.Writes != deploy.Skipped {
				t.Fatalf("candidate check got writes %s, attempts %d, releases %d, error %v", r.Writes, s.calls, s.closed, err)
			}
		})
	}
}

func TestNativeCommitReadbackRecovery(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	p, s := nativeFixture(t, root)
	s.readErr = errors.New("readback connection lost")
	guard := testGuard(t)
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
			return run(ctx, s), nil
		}, guard, nil, nil
	}
	run := func(source string) (deploy.Attempt, error) {
		return workflow.RunChange(t.Context(), testJournals(t, root), p, source, p.Document.Digest(), "", connect, func() time.Time { return now })
	}
	r, err := run("")
	commands := p.Document.Script().Commands
	if err == nil || s.calls != 1 || s.closed != 1 || s.locked || !r.NativeCommit || r.Record.Acked != 1 || !slices.Equal(r.Record.Commands, []string{"commit"}) || len(s.lines) != len(commands)-1 || s.saves != 0 || r.Persistence != deploy.Confirmed {
		t.Fatalf("apply %+v, commits %d lines %d, error %v", r, s.calls, len(s.lines), err)
	}
	for i, line := range s.lines {
		if line != commands[i].Text {
			t.Fatalf("command %d changed", i)
		}
	}
	s.readErr = nil
	v, err := run(r.ID)
	if err != nil || v.Source != r.ID || v.Observation != "expected" || v.Record.Sent() || s.saves != 0 || s.calls != 1 {
		t.Fatal(v, err)
	}
	again, err := run("")
	if err != nil || !again.Previous || s.calls != 1 {
		t.Fatal(again, err)
	}
	s.cfg.Version += ".upgraded"
	if _, err := run(r.ID); !errors.Is(err, deploy.ErrDrift) {
		t.Fatal("accepted changed live version", err)
	}
}

type missingCommitProof struct {
	*candidateBatch
	attempted bool
}

func (s *missingCommitProof) CommitState() (bool, bool, bool) {
	return true, s.calls > 0 && s.attempted, false
}

func TestNativeCommitRequiresIndependentEvidence(t *testing.T) {
	t.Parallel()
	for _, attempted := range []bool{false, true} {
		root := t.TempDir()
		p, dev := nativeFixture(t, root)
		s := &missingCommitProof{candidateBatch: dev, attempted: attempted}
		guard := testGuard(t)
		connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
			return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
				return run(ctx, s), nil
			}, guard, nil, nil
		}
		run := func() (deploy.Attempt, error) {
			return workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, func() time.Time { return now })
		}
		r, err := run()
		if err == nil || r.Writes != deploy.Unconfirmed || r.Persistence != deploy.Unconfirmed || s.saves != 0 ||
			r.Record.Acked != 0 || r.CandidateIssue != "missing_commit_evidence" || s.calls != 1 || s.closed != 1 {
			t.Errorf("attempted=%t writes=%s persisted=%s saves=%d acked=%d issue=%q calls=%d closed=%d err=%v",
				attempted, r.Writes, r.Persistence, s.saves, r.Record.Acked, r.CandidateIssue, s.calls, s.closed, err)
		}
		if _, err := run(); err == nil || s.calls != 1 || s.saves != 0 {
			t.Errorf("unverified commit reopened for writes: commits=%d saves=%d err=%v", s.calls, s.saves, err)
		}
	}
}

type staleCommitProof struct{ *candidateBatch }

func (*staleCommitProof) CommitState() (bool, bool, bool) { return true, true, true }

func TestNativeCommitRejectsPriorTransactionEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	p, dev := nativeFixture(t, root)
	s := &staleCommitProof{dev}
	guard := testGuard(t)
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
			return run(ctx, s), nil
		}, guard, nil, nil
	}
	r, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, func() time.Time { return now })
	if err == nil || s.calls != 0 || s.locked || r.MayHaveWritten() {
		t.Fatalf("reused earlier commit evidence: commits=%d locked=%t writes=%s err=%v", s.calls, s.locked, r.Writes, err)
	}
}
