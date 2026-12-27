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
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"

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
	for _, fault := range []string{"", "partial", "unconfirmed"} {
		t.Run("fault="+fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkConcurrentAdmission(t, fault) })
		})
	}
}

func checkConcurrentAdmission(t *testing.T, fault string) {
	t.Helper()
	root := t.TempDir()
	raw := fixture(t)
	plan, commands := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	dev := &device{text: raw}
	switch fault {
	case "partial":
		dev.failOn = commands[2]
	case "unconfirmed":
		dev.saveErr = errors.New("missing save acknowledgement")
	}
	release := make(chan struct{})
	guard := testGuard(t)
	clock := func() time.Time { return now }
	var sessions atomic.Int32
	open := func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
		if sessions.Add(1) != 1 {
			return errors.New("second device session"), nil
		}
		select {
		case <-release:
			return dev.open(ctx, run)
		case <-ctx.Done():
			return ctx.Err(), nil
		}
	}
	connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		return open, guard, nil, nil
	}
	d := deploy.New(open, deploy.Options{Guard: guard, Journal: historyFor(t, root), Writer: fixed(commands), Now: clock})
	req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest()}
	var cli, sdk deploy.Attempt
	var cliErr, sdkErr error
	journals := testJournals(t, root)
	var wg sync.WaitGroup
	wg.Go(func() {
		cli, cliErr = workflow.RunChange(t.Context(), journals, p, "", req.Confirm, "", connect, clock)
	})
	synctest.Wait() // CLI owns the member and is held at the only opener.
	wg.Go(func() { sdk, sdkErr = d.Deploy(t.Context(), req) })
	synctest.Wait() // SDK is waiting for that member. No wall-clock sleeps.
	if sessions.Load() != 1 || sdk.ID != "" || sdkErr != nil {
		t.Errorf("expected one session and a waiting SDK, got %d sessions, SDK %q, %v", sessions.Load(), sdk.ID, sdkErr)
	}
	close(release)
	wg.Wait()
	if fault != "" {
		checkInterruptedAdmission(t, dev, commands, sessions.Load(), cli, sdk, cliErr, sdkErr)
		return
	}
	if cliErr != nil || sdkErr != nil {
		t.Fatalf("CLI: %v, SDK: %v", cliErr, sdkErr)
	}
	if sessions.Load() != 1 || dev.saves != 1 || !slices.Equal(dev.writes, commands) {
		t.Fatalf("sessions %d, saves %d, writes %d", sessions.Load(), dev.saves, len(dev.writes))
	}
	if cli.Previous || !sdk.Previous || cli.ID == "" || sdk.ID == "" || cli.ID == sdk.ID ||
		cli.Origin != cli.ID || sdk.Origin != cli.ID || sdk.Persistence != deploy.Confirmed {
		t.Fatalf("original %q, replay %q, replay origin %q", cli.ID, sdk.ID, sdk.Origin)
	}
}

func checkInterruptedAdmission(t *testing.T, dev *device, commands []string, sessions int32, cli, sdk deploy.Attempt, cliErr, sdkErr error) {
	t.Helper()
	if cliErr == nil || !cli.MayHaveWritten() || !errors.Is(sdkErr, deploy.ErrUnconfirmedExecution) ||
		!sdk.Previous || sdk.Origin != cli.ID || sdk.ID == cli.ID || sdk.Failure != failure.CodeUnconfirmed {
		t.Fatalf("CLI %q: %v, SDK %q (previous %t): %v", cli.ID, cliErr, sdk.ID, sdk.Previous, sdkErr)
	}
	wantSaves := 1
	if dev.failOn != "" {
		commands = commands[:2]
		wantSaves = 0
	}
	if sessions != 1 || dev.saves != wantSaves || !slices.Equal(dev.writes, commands) {
		t.Fatalf("interrupted execution was repeated: sessions %d, saves %d, writes %d", sessions, dev.saves, len(dev.writes))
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

func TestAdmissionFailureBeforeSession(t *testing.T) {
	// Keep the cases sequential under one physical lock until all return.
	root := t.TempDir()
	raw := fixture(t)
	plan, _ := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	h := historyFor(t, root)
	req := deploy.Request{Device: labDevice, Review: p.Document, Confirm: p.Document.Digest()}
	owner, err := h.Begin(t.Context(), deploy.Attempt{Plan: string(req.Confirm), Operation: "apply"}, labDevice.Mgmt)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	_, unlock, err := owner.Lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	d := deploy.NewDeferred(h, nil, func(context.Context, time.Time) (deploy.Preparation, error) {
		t.Error("requested credentials while the member was locked")
		return deploy.Preparation{}, errors.New("unexpected preparation")
	})
	for _, tc := range []admissionCase{
		{failure.CodeBusy, time.Minute, 30 * time.Second, context.DeadlineExceeded},
		{failure.CodeTimeout, time.Second, time.Second, context.DeadlineExceeded},
		{failure.CodeCancelled, time.Minute, 0, context.Canceled},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				checkFailedAdmission(t, h, d, req, tc)
			})
		})
	}
}

type admissionCase struct {
	code           failure.Code
	limit, elapsed time.Duration
	cause          error
}

func checkFailedAdmission(t *testing.T, h *filestore.Executions, d *deploy.Deployer, req deploy.Request, tc admissionCase) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), tc.limit)
	defer cancel()
	start := time.Now()
	var a deploy.Attempt
	var err error
	var wg sync.WaitGroup
	wg.Go(func() { a, err = d.Deploy(ctx, req) })
	synctest.Wait()
	if tc.code == failure.CodeCancelled {
		cancel()
	}
	wg.Wait()
	if time.Since(start) != tc.elapsed || !errors.Is(err, tc.cause) || failure.Primary(err) != tc.code || failure.Reason(err) != "member_lock" {
		t.Fatalf("admission took %v, code %q, cause %v", time.Since(start), failure.Primary(err), err)
	}
	stored, loadErr := h.Attempt(t.Context(), a.ID)
	if loadErr != nil || stored.Failure != tc.code || stored.Status != "incomplete" || stored.MayHaveWritten() || stored.Origin != "" {
		t.Fatalf("stored %q, failure %q, origin %q, error %v", stored.Status, stored.Failure, stored.Origin, loadErr)
	}
	if pending, err := h.Pending(t.Context(), req.Device.Mgmt); err != nil || pending != "" {
		t.Fatalf("blocked attempt created a write marker %q: %v", pending, err)
	}
}
