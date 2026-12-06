package deploy_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/failure"
	netjournal "github.com/gatework/netops/store/journal"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/traffic"
)

func issueForTest(t *testing.T, root string, vendor firemon.Vendor, raw string, plan *design.Plan) (*workflow.StoredPlan, *firemon.Firewall) {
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
	target := labDevice
	target.Platform = vendor.PlatformKey()
	b := planfile.Binding{Target: target, TimeZone: "UTC", SSHPort: 22}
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
	if err := workflow.StorePlan(t.Context(), root, doc, b, cfg); err != nil {
		t.Fatal(err)
	}
	stored, err := workflow.LoadPlan(t.Context(), root, string(doc.Digest()))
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
	run := func(source string) (workflow.AttemptResult, error) {
		return workflow.RunChange(t.Context(), root, p, source, p.Document.Digest(), connect, func() time.Time { return now })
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
	if !errors.Is(err, workflow.ErrPersistenceUnknown) || check.Record.Mode != apply.ModeDryRun || check.Observation != "expected" || check.ID == failed.ID || check.Source != failed.ID || check.Record.Sent() || len(d.writes) != writes || d.saves != saves {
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
func (s *candidateBatch) Commit(_ context.Context, lines []string) error {
	s.calls++
	s.lines = slices.Clone(lines)
	s.cfg = s.after.Clone()
	return nil
}
func (s *candidateBatch) CommitState() (bool, bool, bool) { return true, s.calls != 0, s.calls != 0 }

func nativeFixture(t *testing.T, root string) (*workflow.StoredPlan, *candidateBatch) {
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
	run := func(source string) (workflow.AttemptResult, error) {
		return workflow.RunChange(t.Context(), root, p, source, p.Document.Digest(), connect, func() time.Time { return now })
	}
	r, err := run("")
	commands := p.Document.Script().Commands
	if err == nil || s.calls != 1 || !r.NativeCommit || r.Record.Acked != 1 || !slices.Equal(r.Record.Commands, []string{"commit"}) || len(s.lines) != len(commands)-1 || s.saves != 0 || r.Persistence != deploy.Confirmed {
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
