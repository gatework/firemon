package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/netops/apply"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/change"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

type staleApproval struct{ *planfile.Document }

func fixedCommandScript(d *planfile.Document) deploy.Writer {
	return deploy.WriterFunc(func(*design.Plan) (change.Script, error) {
		return d.Script(), nil
	})
}

func (staleApproval) CheckModel() error { return planfile.ErrModelVersion }

func testJournals(t *testing.T, root string) filestore.Journals {
	t.Helper()
	env := filestore.JournalEnvironment{Layout: nboot.Env{App: "firemon", Home: root, Environ: map[string]string{"GATEWORK_DATA_HOME": filepath.Join(root, "test-data")}}, Name: "lab"}
	j, err := env.Bind(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func historyFor(t *testing.T, root string) *filestore.Executions {
	t.Helper()
	j, err := testJournals(t, root).OpenExecutions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestSDKChecksModelBeforeSession(t *testing.T) {
	t.Parallel()
	raw := fixture(t)
	plan, cmds := planFor(t, raw)
	_, doc := sealedAccess(t, raw, plan, labDevice, false)
	dev := &device{text: raw}
	d := deploy.New(dev.open, deploy.Options{
		Guard: testGuard(t), Writer: fixed(cmds), Journal: historyFor(t, t.TempDir()), Now: func() time.Time { return now },
	})
	_, err := d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: staleApproval{doc}, Confirm: doc.Digest()})
	if !errors.Is(err, planfile.ErrModelVersion) || dev.fw != nil || len(dev.writes) != 0 {
		t.Fatalf("stale model reached device: read %t, writes %d, err %v", dev.fw != nil, len(dev.writes), err)
	}
}

func TestSDKChecksApprovalBindingBeforeSession(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	var missing *planfile.Document
	for _, tc := range []struct {
		name   string
		review *planfile.Document
		alias  string
	}{
		{"other inventory", p.Document, "unreviewed-alias"},
		{"empty approval", &planfile.Document{}, ""},
		{"missing approval", missing, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := labDevice
			if tc.alias != "" {
				target.ID = tc.alias
			}
			dev := &device{text: raw}
			d := deploy.New(dev.open, deploy.Options{
				Guard: testGuard(t), Writer: fixed(commands), Journal: historyFor(t, t.TempDir()), Now: func() time.Time { return now },
			})
			req := deploy.Request{Plan: plan, Device: target, Review: tc.review, Confirm: p.Document.Digest()}
			_, err := d.Deploy(t.Context(), req)
			if !errors.Is(err, deploy.ErrReviewMismatch) || dev.fw != nil || len(dev.writes) != 0 {
				t.Fatalf("bad binding reached device: read %t, writes %d, err %v", dev.fw != nil, len(dev.writes), err)
			}
		})
	}
}

func TestSDKRequiresPublicationToReviewedEnvironment(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	b := planfile.Binding{Target: labDevice, TimeZone: "UTC", SSHPort: 22, Environment: "lab"}
	p, _ := issueWithBinding(t, root, firemon.VendorHillstone, raw, plan, b)
	for _, tc := range []struct {
		name string
		pub  *deploy.Publication
	}{
		{"no publication", nil},
		{"wrong environment", &deploy.Publication{Environment: "other"}},
		{"missing callbacks", &deploy.Publication{Environment: "lab"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest(), Publication: tc.pub}
			dev := &device{text: raw}
			d := deploy.New(dev.open, deploy.Options{
				Guard: testGuard(t), Writer: fixed(commands), Journal: historyFor(t, t.TempDir()), Now: func() time.Time { return now },
			})
			_, err := d.Deploy(t.Context(), req)
			if !errors.Is(err, deploy.ErrReviewMismatch) || dev.fw != nil || len(dev.writes) != 0 {
				t.Fatalf("source mismatch: read %t, writes %d, err %v", dev.fw != nil, len(dev.writes), err)
			}
		})
	}
}

type brokenAttemptStore struct {
	*filestore.Executions
	phase string
}

func (s brokenAttemptStore) Begin(ctx context.Context, initial deploy.Attempt, host netip.Addr) (deploy.AttemptLog, error) {
	log, err := s.Executions.Begin(ctx, initial, host)
	return brokenAttemptLog{AttemptLog: log, phase: s.phase}, err
}

type brokenAttemptLog struct {
	deploy.AttemptLog
	phase string
}

func (l brokenAttemptLog) Save(ctx context.Context, result deploy.Attempt) error {
	if l.phase == "save" && result.Status == "complete" {
		return errors.New("failed result write")
	}
	return l.AttemptLog.Save(ctx, result)
}

func (l brokenAttemptLog) Clear(ctx context.Context, owner string) error {
	if l.phase == "clear" {
		return errors.New("failed removal")
	}
	return l.AttemptLog.Clear(ctx, owner)
}

func TestSDKReportsFailedAttemptSettlement(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"save", "clear"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			raw := fixture(t)
			plan, commands := planFor(t, raw)
			p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
			dev := &device{text: raw}
			j := brokenAttemptStore{Executions: historyFor(t, root), phase: phase}
			d := deploy.New(dev.open, deploy.Options{
				Guard: testGuard(t), Writer: fixed(commands), Journal: j, Now: func() time.Time { return now },
			})
			req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest()}
			a, err := d.Deploy(t.Context(), req)
			if err == nil || a.Status != "incomplete" || a.Failure != failure.CodeStorage || a.Persistence != deploy.Confirmed {
				t.Fatalf("storage failure: status %s, failure %s, persistence %s, err %v", a.Status, a.Failure, a.Persistence, err)
			}
			if id, err := j.Pending(t.Context(), labDevice.Mgmt); err != nil || id != a.ID {
				t.Fatalf("pending %q, err %v", id, err)
			}
			if stored, err := j.Attempt(t.Context(), a.ID); err != nil || stored.Status == "complete" {
				t.Fatalf("stored %q, err %v", stored.Status, err)
			}
			if _, err := d.Deploy(t.Context(), req); !errors.Is(err, deploy.ErrUnconfirmedExecution) || dev.saves != 1 {
				t.Fatalf("duplicate after %s failed: %v", phase, err)
			}
		})
	}
}

func secondRequest(t *testing.T, root string, fw *firemon.Firewall, in design.Intent) (deploy.Request, *filestore.StoredPlan) {
	t.Helper()
	in.Service, _ = traffic.ParseServiceSet("tcp/9443")
	another, err := design.New(fw, design.Options{Now: func() time.Time { return now }}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	alias := ndevice.Device{ID: "other-inventory", Platform: labDevice.Platform, Mgmt: labDevice.Mgmt}
	b, _ := issueWithBinding(t, root, firemon.VendorHillstone, fixture(t), another, planfile.Binding{Target: alias, TimeZone: "UTC", SSHPort: 22})
	alias.Mgmt = netip.MustParseAddr("::ffff:192.0.2.1")
	return deploy.Request{Plan: another, Device: alias, Review: b.Document, Confirm: b.Document.Digest()}, b
}

func TestConcurrentCLIAndSDKShareOnePhysicalExecution(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	dev := &device{text: raw}
	guard := testGuard(t)
	clock := func() time.Time { return now }
	var sessions atomic.Int32
	open := func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
		if sessions.Add(1) != 1 {
			return errors.New("second device session"), nil
		}
		return dev.open(ctx, run)
	}
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return open, guard, nil, nil
	}
	d := deploy.New(open, deploy.Options{Guard: guard, Journal: historyFor(t, root), Writer: fixed(commands), Now: clock})
	req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest()}
	var cli, sdk deploy.Attempt
	var cliErr, sdkErr error
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		cli, cliErr = workflow.RunChange(t.Context(), testJournals(t, root), p, "", req.Confirm, "", connect, clock)
	})
	wg.Go(func() {
		<-start
		sdk, sdkErr = d.Deploy(t.Context(), req)
	})
	close(start)
	wg.Wait()
	if cliErr != nil || sdkErr != nil {
		t.Fatalf("CLI: %v, SDK: %v", cliErr, sdkErr)
	}
	if sessions.Load() != 1 || dev.saves != 1 || !slices.Equal(dev.writes, commands) {
		t.Fatalf("sessions %d, saves %d, writes %d", sessions.Load(), dev.saves, len(dev.writes))
	}
	original, replay := cli, sdk
	if cli.Previous {
		original, replay = sdk, cli
	}
	if original.Previous || !replay.Previous || original.ID == "" || replay.ID == "" || original.ID == replay.ID ||
		original.Origin != original.ID || replay.Origin != original.ID || replay.Persistence != deploy.Confirmed {
		t.Fatalf("original %q, replay %q, replay origin %q", original.ID, replay.ID, replay.Origin)
	}
}

func TestPhysicalWriteBarrierAcrossPlansAndEntrypoints(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"sdk", "cli"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			raw := fixture(t)
			plan, cmds := planFor(t, raw)
			a, fw := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
			next, b := secondRequest(t, root, fw, plan.Intent)
			dev := &device{text: raw, failOn: cmds[2]}
			guard := testGuard(t)
			clock := func() time.Time { return now }
			connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
				return dev.open, guard, nil, nil
			}
			var id string
			var err error
			if source == "sdk" {
				d := deploy.New(dev.open, deploy.Options{Guard: guard, Journal: historyFor(t, root), Writer: fixed(cmds), Now: clock})
				r, failureErr := d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: a.Document, Confirm: a.Document.Digest()})
				id, err = r.Origin, failureErr
			} else {
				r, failureErr := workflow.RunChange(t.Context(), testJournals(t, root), a, "", a.Document.Digest(), "", connect, clock)
				id, err = r.ID, failureErr
			}
			if err == nil || len(dev.writes) == 0 {
				t.Fatal("fixture did not fail after partial writes", err)
			}
			pending, err := historyFor(t, root).Pending(t.Context(), next.Device.Mgmt)
			if err != nil || pending == "" || pending != id {
				t.Errorf("no durable barrier: pending %q, source %q, err %v", pending, id, err)
			}
			noSession := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
				t.Error("second plan opened a device with an unresolved write")
				return errors.New("unexpected session"), nil
			}
			d := deploy.New(noSession, deploy.Options{Guard: guard, Journal: historyFor(t, root), Writer: fixedCommandScript(b.Document), Now: clock})
			if _, err := d.Deploy(t.Context(), next); !errors.Is(err, deploy.ErrUnconfirmedExecution) {
				t.Errorf("second SDK plan: %v", err)
			}
			reject := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
				t.Error("second plan requested credentials")
				return nil, guard, nil, errors.New("unexpected session")
			}
			if _, err := workflow.RunChange(t.Context(), testJournals(t, root), b, "", b.Document.Digest(), "", reject, clock); failure.Primary(err) != failure.CodeUnconfirmed {
				t.Errorf("second CLI plan: %v", err)
			}
		})
	}
}

func TestExpiredApprovalCanReconcileAProvedBaseline(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plain, _ := planFor(t, raw)
	_, fw := issueForTest(t, root, firemon.VendorHillstone, raw, plain)
	instant := now
	clock := func() time.Time { return instant }
	in := plain.Intent
	in.Until = now.Add(time.Hour)
	plan, err := design.New(fw, design.Options{Now: clock, Capabilities: hillstone.Capabilities()}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	dev := &device{text: raw, failOn: p.Document.Script().Commands[2].Text}
	guard := testGuard(t)
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return dev.open, guard, nil, nil
	}
	failed, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, clock)
	if err == nil || !failed.MayHaveWritten() {
		t.Fatal(failed, err)
	}
	instant = in.Until.Add(time.Hour)
	dev.text = raw
	check, err := workflow.RunChange(t.Context(), testJournals(t, root), p, failed.ID, "", "", connect, clock)
	if !errors.Is(err, deploy.ErrNotApplied) || check.Observation != "baseline" || check.Record.Sent() {
		t.Fatalf("baseline is independent of current eligibility: %+v %v", check, err)
	}
	if pending, err := historyFor(t, root).Pending(t.Context(), labDevice.Mgmt); err != nil || pending != "" {
		t.Fatalf("unresolved marker %q, err %v", pending, err)
	}
	n := len(dev.writes)
	if _, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, clock); err == nil || len(dev.writes) != n {
		t.Fatalf("expired approval sent again: %v", err)
	}
}

// The attempt checkpoint survives but the final shared receipt did not reach disk.
type lostSettlement struct{ *filestore.Executions }

func (j lostSettlement) SaveReceipt(ctx context.Context, r deploy.Receipt) error {
	if r.Settled {
		return errors.New("terminal checkpoint unavailable")
	}
	return j.Executions.SaveReceipt(ctx, r)
}

func TestSDKReconciliationRepairsInterruptedSettlement(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	approval, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	dev := &device{text: raw}
	guard := testGuard(t)
	clock := func() time.Time { return now }
	opts := deploy.Options{
		Guard: guard, Writer: fixed(commands), Journal: lostSettlement{historyFor(t, root)}, Now: clock,
	}
	req := deploy.Request{Plan: plan, Device: labDevice, Review: approval.Document, Confirm: approval.Document.Digest()}
	r, err := deploy.New(dev.open, opts).Deploy(t.Context(), req)
	if err == nil || !r.ReportUnconfirmed || r.Record.Status != apply.StatusUncertain || r.Record.Stage != apply.StageJournal || !r.Record.Observed.Valid() ||
		r.Persistence != deploy.Confirmed || r.ID != r.Origin {
		t.Fatalf("lost settlement: persistence %s, report unconfirmed %t, err %v", r.Persistence, r.ReportUnconfirmed, err)
	}
	before := len(dev.writes)
	j := historyFor(t, root)
	if pending, err := j.Pending(t.Context(), labDevice.Mgmt); err != nil || pending != r.ID {
		t.Fatalf("lost marker %q: %v", pending, err)
	}
	opts.Journal = j
	d := deploy.New(dev.open, opts)
	check, err := d.Verify(t.Context(), req, r.ID)
	if err != nil || check.Observation != "expected" || check.Record.Sent() || check.ID == r.ID || check.Source != r.ID {
		t.Fatalf("verification %s: %v", check.Observation, err)
	}
	if check.MayHaveWritten() {
		t.Error("dry-run verification counted as a new write")
	}
	repeat, err := d.Deploy(t.Context(), req)
	if err != nil || !repeat.Previous || repeat.Origin != r.ID || len(dev.writes) != before || dev.saves != 1 {
		t.Fatalf("recovery: previous %t, writes %d/%d, saves %d, err %v", repeat.Previous, len(dev.writes), before, dev.saves, err)
	}
}

func TestSDKVerifiesOnlyTheOriginalCLIAttempt(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	approval, fw := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	other, _ := secondRequest(t, root, fw, plan.Intent)
	dev := &device{text: raw, saveErr: errors.New("acknowledgement unavailable")}
	guard := testGuard(t)
	clock := func() time.Time { return now }
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return dev.open, guard, nil, nil
	}
	original, err := workflow.RunChange(t.Context(), testJournals(t, root), approval, "", approval.Document.Digest(), "", connect, clock)
	if err == nil || original.Persistence != deploy.Unconfirmed {
		t.Fatalf("bad fixture: %v", err)
	}
	n := len(dev.writes)
	j := historyFor(t, root)
	d := deploy.New(dev.open, deploy.Options{Guard: guard, Writer: fixed(commands), Journal: j, Now: clock})
	if _, err := d.Verify(t.Context(), other, original.ID); !errors.Is(err, deploy.ErrReviewMismatch) {
		t.Fatalf("different approval accepted: %v", err)
	}
	req := deploy.Request{Plan: plan, Device: labDevice, Review: approval.Document}
	read, err := d.Verify(t.Context(), req, original.ID)
	if !errors.Is(err, deploy.ErrPersistenceUnknown) || read.Observation != "expected" {
		t.Fatalf("running configuration substituted for persistence: %s %v", read.Observation, err)
	}
	if _, err := d.Verify(t.Context(), req, read.ID); !errors.Is(err, deploy.ErrUnconfirmedExecution) {
		t.Fatalf("wrong source bypassed marker: %v", err)
	}
	dev.text = raw
	check, err := d.Verify(t.Context(), req, original.ID)
	if !errors.Is(err, deploy.ErrNotApplied) || check.Observation != "baseline" || len(dev.writes) != n || dev.saves != 1 {
		t.Fatalf("read-only recovery: %s, err %v", check.Observation, err)
	}
	if id, err := j.Pending(t.Context(), labDevice.Mgmt); err != nil || id != "" {
		t.Fatalf("marker %q, err %v", id, err)
	}
}
