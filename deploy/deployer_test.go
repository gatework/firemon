package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/secret"
	filelease "github.com/gatework/netops/v2/store/lease"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"
)

var now = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

// device is an in-memory StoneOS: configuration lines written in
// configuration mode are appended to the running configuration.
type device struct {
	identity   ndevice.Device
	beforeSave func(context.Context)

	text         string
	writes       []string
	failOn       string
	saveErr      error
	saves        int
	role         firemon.HARole
	readbackRole firemon.HARole
	fw           *firemon.Firewall
	extra        string // appended by the device after the last write
}

func (d *device) Read(ctx context.Context) (*firemon.Firewall, error) {
	cfg, err := hillstone.New(hillstone.Options{}).ParseContext(ctx, d.text)
	if err != nil {
		return nil, err
	}
	d.fw, err = firemon.Compile(cfg)
	return d.fw, err
}

func (d *device) Write(_ context.Context, cmd change.Command) error {
	command := cmd.Text
	if command == d.failOn {
		return errors.New("device rejected command")
	}
	d.writes = append(d.writes, command)
	if command == "exit" && d.extra != "" && len(d.writes) > 1 {
		defer func() { d.text += d.extra; d.extra = "" }()
	}
	if command != "configure" {
		d.text += command + "\n" // the final exit leaves configuration mode and is ignored by the parser
	}
	return nil
}

func (d *device) Device() ndevice.Device {
	if d.identity.Mgmt.IsValid() {
		return d.identity
	}
	return labDevice
}

func (d *device) Save(ctx context.Context) error {
	if d.beforeSave != nil {
		d.beforeSave(ctx)
	}
	d.saves++
	return d.saveErr
}
func (d *device) CommitState() (bool, bool, bool)                  { return false, false, false }
func (d *device) Readback() (*firemon.Firewall, string, time.Time) { return d.fw, d.text, now }
func (d *device) Role(context.Context) (firemon.HARole, error) {
	if len(d.writes) != 0 && d.readbackRole != "" {
		return d.readbackRole, nil
	}
	return d.role, nil
}

var labDevice = ndevice.Device{ID: "192.0.2.1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}

func testGuard(t *testing.T) deploy.Guard {
	t.Helper()
	st, err := filelease.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return deploy.Guard{Leases: lease.NewManager(st, nil)}
}

func (d *device) open(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
	return run(ctx, d), nil
}

// journal keeps every execution record in memory.
func newJournal(t *testing.T) *journal {
	t.Helper()
	return &journal{Executions: historyFor(t, t.TempDir())}
}

type journal struct {
	*filestore.Executions
	failFirstIntent        bool
	failAfterSave          bool
	failReadbackCheckpoint bool
	records                []apply.Record
	receipt                deploy.Receipt
	hasReceipt             bool
}

func (j *journal) Receipt(context.Context, apply.Identity) (deploy.Receipt, bool, error) {
	return j.receipt, j.hasReceipt, nil
}

func (j *journal) SaveReceipt(_ context.Context, r deploy.Receipt) error {
	if j.failReadbackCheckpoint && r.Readback == deploy.Confirmed {
		j.failReadbackCheckpoint = false
		return errors.New("cannot record verified readback")
	}
	if j.failAfterSave && r.Persistence == deploy.Confirmed && !r.Settled {
		j.failAfterSave = false
		return errors.New("cannot record device save acknowledgement")
	}
	j.receipt, j.hasReceipt = r, true
	return nil
}

func (j *journal) Execution(string, string) apply.Journal { return j }

func (j *journal) Write(_ context.Context, r apply.Record) error {
	if j.failFirstIntent && r.Pending != nil && *r.Pending == 0 {
		j.failFirstIntent = false
		return errors.New("cannot persist the first write intent")
	}
	j.records = append(j.records, r)
	return nil
}

func fixture(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vendors", "hillstone", "testdata", "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func planFor(t *testing.T, text string) (*design.Plan, []string) {
	t.Helper()
	cfg, err := hillstone.New(hillstone.Options{}).Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{Name: "req"}
	in.Src, _ = traffic.ParseAddressSet("10.0.5.0/24")
	in.Dst, _ = traffic.ParseAddressSet("172.16.0.40")
	in.Service, _ = traffic.ParseServiceSet("tcp/8443")
	p, err := design.New(fw, design.Options{Now: func() time.Time { return now }}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	script, err := hillstone.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, hillstone.DeployCommands(script)
}

func TestDeployer_Deploy(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text}
	j := newJournal(t)
	writer := deploy.WriterFunc(func(p *design.Plan) (change.Script, error) {
		script, err := fixed(commands).Script(p)
		if err == nil {
			script.Commands[1].Sensitive = true
		}
		return script, err
	})
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: writer, Journal: j, Now: func() time.Time { return now }})
	req := approved(t, p, labDevice, writer)
	receipt, err := d.Deploy(t.Context(), req)
	if err != nil {
		t.Fatalf("deploy: %v (state %+v)", err, receipt.Record)
	}
	if receipt.Record.Status != apply.StatusVerified || len(dev.writes) != len(commands) {
		t.Fatalf("status %s, %d writes of %d", receipt.Record.Status, len(dev.writes), len(commands))
	}
	repeated, err := d.Deploy(t.Context(), req)
	if err != nil || !repeated.Previous || repeated.Record.Commands[1] != secret.Mask || len(dev.writes) != len(commands) {
		t.Fatalf("previous execution with a sensitive command: previous %t, writes %d, error %v", repeated.Previous, len(dev.writes), err)
	}
}

func TestDeployer_PersistsCloseFailure(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text}
	j := newJournal(t)
	_, review := sealedAccess(t, text, p, labDevice, false)
	closeErr := errors.New("session close failed")
	open := func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
		err := run(ctx, dev)
		pending, found, priorErr := deploy.PreviousReview(ctx, j, review)
		if err != nil || !found || !errors.Is(priorErr, deploy.ErrUnconfirmedExecution) || pending.Settled || pending.Persistence != deploy.Confirmed {
			t.Fatalf("premature terminal receipt: %+v, found %t, errors %v/%v", pending, found, err, priorErr)
		}
		return err, closeErr
	}
	d := deploy.New(open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: j, Now: func() time.Time { return now }})
	pub := &deploy.Publication{Name: "edge", Environment: "lab",
		Archive: func(context.Context, *firemon.Firewall, string, time.Time, deploy.Phase) error {
			t.Fatal("close failure replaced verified shared evidence")
			return nil
		},
	}
	receipt, err := d.Deploy(t.Context(), deploy.Request{Plan: p, Device: labDevice, Review: review, Confirm: review.Digest(), Publication: pub})
	if !errors.Is(err, closeErr) || receipt.Archive != deploy.Failed || !receipt.ReportUnconfirmed || receipt.Record.Status != apply.StatusUncertain {
		t.Fatalf("receipt = %+v, error = %v", receipt, err)
	}
	last := j.records[len(j.records)-1]
	if last.Status != apply.StatusUncertain || last.Stage != apply.StageClose {
		t.Fatalf("persisted status = %s, stage = %s", last.Status, last.Stage)
	}
}

func TestDeployer_RefusesDrift(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text + "address \"late\"\n  ip 192.0.2.1/32\nexit\n"}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: newJournal(t), Now: func() time.Time { return now }})
	_, err := d.Deploy(t.Context(), approved(t, p, labDevice, fixed(commands)))
	if !errors.Is(err, deploy.ErrDrift) || len(dev.writes) != 0 {
		t.Fatalf("err %v writes %d", err, len(dev.writes))
	}
}

func TestDeployer_StopsOnRejectedCommand(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text, failOn: commands[2]}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: newJournal(t), Now: func() time.Time { return now }})
	receipt, err := d.Deploy(t.Context(), approved(t, p, labDevice, fixed(commands)))
	if err == nil || receipt.Record.Status == apply.StatusVerified || len(dev.writes) != 2 {
		t.Fatalf("err %v status %s writes %d", err, receipt.Record.Status, len(dev.writes))
	}
}

// TestD7_UnexpectedReadbackFails covers a device that changes more than
// the plan: the readback must be the baseline plus the plan exactly.
func TestD7_UnexpectedReadbackFails(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text, extra: "address \"device-added\"\n  ip 192.0.2.77/32\nexit\n"}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: newJournal(t), Now: func() time.Time { return now }})
	_, err := d.Deploy(t.Context(), approved(t, p, labDevice, fixed(commands)))
	if !errors.Is(err, deploy.ErrUnexpectedReadback) {
		t.Fatalf("got %v", err)
	}
}

func fixed(commands []string) deploy.Writer {
	return deploy.WriterFunc(func(plan *design.Plan) (change.Script, error) {
		s, err := hillstone.Renderer{}.Render(plan)
		if err != nil {
			return change.Script{}, err
		}
		wire := change.Script{Commands: change.Commands(commands...)}
		if len(s.Rollback) > 0 {
			wire.Rollback = change.Commands(hillstone.DeployCommands(design.Script{Commands: s.Rollback})...)
		}
		return wire, nil
	})
}

func TestDeployer_ReviewedWireAndBaseline(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	_, review := sealedAccess(t, text, plan, labDevice, false)
	for _, field := range []string{"baseline", "forward boundary", "rollback boundary"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			p := *plan
			if field == "baseline" {
				p.Baseline = string(evidence.DigestString("another baseline"))
			}
			writer := deploy.WriterFunc(func(p *design.Plan) (change.Script, error) {
				s, err := fixed(commands).Script(p)
				switch field {
				case "forward boundary":
					s.Commands = s.Commands[1:]
				case "rollback boundary":
					s.Rollback = s.Rollback[:len(s.Rollback)-1]
				}
				return s, err
			})
			open := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
				t.Fatal("opened a device for an unreviewed script or baseline")
				return nil, nil
			}
			d := deploy.New(open, deploy.Options{Guard: testGuard(t), Writer: writer, Journal: newJournal(t)})
			if _, err := d.Deploy(t.Context(), deploy.Request{Device: labDevice, Plan: &p, Review: review, Confirm: review.Digest()}); !errors.Is(err, deploy.ErrReviewMismatch) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestDeployer_RefreshAfterDeviceAcknowledgement(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, commands := planFor(t, text)
	dev := &device{text: text}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: &journal{Executions: historyFor(t, t.TempDir()), failAfterSave: true}, Now: func() time.Time { return now }})
	refreshed := 0
	req := approved(t, p, labDevice, fixed(commands))
	req.Publication = &deploy.Publication{Name: "edge", Snapshot: func(context.Context, *firemon.Firewall, string, time.Time, deploy.Phase) error {
		refreshed++
		return nil
	}}
	first, err := d.Deploy(t.Context(), req)
	if !errors.Is(err, deploy.ErrUnconfirmedExecution) && failure.Primary(err) != failure.CodeStorage ||
		first.Record.Status != apply.StatusUncertain || first.Record.Stage != apply.StageJournal ||
		len(first.Record.Steps) != 1 || !first.Record.Steps[0].Acked ||
		first.Persistence != deploy.Confirmed || first.Snapshot != deploy.Confirmed {
		t.Fatalf("unreported checkpoint error or lost snapshot: %+v, %v", first, err)
	}
	next, err := d.Deploy(t.Context(), req)
	if !errors.Is(err, deploy.ErrUnconfirmedExecution) || !next.Previous || next.Snapshot != deploy.Confirmed || refreshed != 1 || dev.saves != 1 {
		t.Fatalf("repeated data or missing snapshot: %+v, %v, %d refreshes, %d saves", next, err, refreshed, dev.saves)
	}
}

func TestDeployer_PublishesVerifiedRunningState(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		save, snapshot, archive deploy.Phase
	}{
		{"snapshot unavailable", deploy.Confirmed, deploy.Failed, deploy.Confirmed},
		{"environment unavailable", deploy.Confirmed, deploy.Confirmed, deploy.Failed},
		{"cancel during save", deploy.Unconfirmed, deploy.Confirmed, deploy.Confirmed},
		{"lost verification checkpoint", deploy.Skipped, deploy.Confirmed, deploy.Confirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			start := fixture(t)
			p, cmds := planFor(t, start)
			dev := &device{text: start}
			if tc.name == "cancel during save" {
				dev.beforeSave = func(context.Context) { cancel() }
				dev.saveErr = context.Canceled
			}
			j := &journal{Executions: historyFor(t, t.TempDir()), failReadbackCheckpoint: tc.name == "lost verification checkpoint"}
			_, review := sealedAccess(t, start, p, labDevice, false)
			d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(cmds), Journal: j, Now: func() time.Time { return now }})
			seen := 0
			sink := func(phase deploy.Phase) func(context.Context, *firemon.Firewall, string, time.Time, deploy.Phase) error {
				return func(ctx context.Context, fw *firemon.Firewall, raw string, at time.Time, save deploy.Phase) error {
					seen++
					if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || fw != dev.fw || raw != dev.text || raw == start || !at.Equal(now) || save != tc.save {
						t.Fatalf("inconsistent verified readback: at=%v save=%s bounded=%t ctx=%v", at, save, bounded, ctx.Err())
					}
					if phase == deploy.Failed {
						return errors.New("unavailable query source")
					}
					return nil
				}
			}
			marks := 0
			pub := &deploy.Publication{
				Name: "edge", Environment: "lab",
				Begin: func(_ context.Context, _ *firemon.Firewall, _ string, _ time.Time, at time.Time) error {
					marks++
					if len(dev.writes) != 0 || at.IsZero() {
						t.Fatal("previous generation still current after sending started")
					}
					return nil
				},
				Snapshot: sink(tc.snapshot), Archive: sink(tc.archive),
			}
			req := deploy.Request{Plan: p, Device: labDevice, Review: review, Confirm: review.Digest(), Publication: pub}
			r, err := d.Deploy(ctx, req)
			if err == nil || seen != 2 || marks != 1 || r.Snapshot != tc.snapshot || r.Archive != tc.archive ||
				r.Persistence != tc.save || r.Readback != deploy.Confirmed || !r.ObservedAt.Equal(now) ||
				r.SnapshotName != "edge" || r.Environment != "lab" {
				t.Fatalf("incomplete publication: %+v, %v, destinations=%d marks=%d", r, err, seen, marks)
			}
			previous, repeatErr := d.Deploy(t.Context(), req)
			if tc.save == deploy.Confirmed && (r.Record.Status != apply.StatusVerified || previous.Record.Status != apply.StatusVerified || errors.Is(repeatErr, deploy.ErrUnconfirmedExecution)) {
				t.Fatalf("local publication failure obscured verified physical execution: %+v, %v", previous, repeatErr)
			}
			if repeatErr == nil || !previous.Previous || len(dev.writes) != len(cmds) || seen != 2 || marks != 1 ||
				errors.Is(repeatErr, deploy.ErrArchive) != (tc.archive == deploy.Failed) ||
				errors.Is(repeatErr, deploy.ErrSnapshot) != (tc.snapshot == deploy.Failed) {
				t.Fatalf("unexpected repeat: %+v, %v, writes=%d", previous, repeatErr, len(dev.writes))
			}
		})
	}
}

// A fresh caller opens the durable journal and sees exactly where the
// previous execution stopped. A local snapshot failure leaves the verified
// device and its persistence evidence intact.
func TestDeployer_ReceiptsAcrossInvocations(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                          string
		wantPersistence, wantSnapshot deploy.Phase
		repeatErr                     error
	}{
		{"verified", deploy.Confirmed, deploy.Confirmed, nil},
		{"save failed", deploy.Unconfirmed, deploy.Confirmed, deploy.ErrUnconfirmedExecution},
		{"snapshot failed", deploy.Confirmed, deploy.Failed, deploy.ErrSnapshot},
		{"partially sent", deploy.Skipped, deploy.Unconfirmed, deploy.ErrUnconfirmedExecution},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			text := fixture(t)
			plan, commands := planFor(t, text)
			reviewPath, review := sealedAccess(t, text, plan, labDevice, false)
			dev := &device{text: text}
			if tt.name == "save failed" {
				dev.saveErr = errors.New("no affirmative save evidence")
			}
			if tt.name == "partially sent" {
				dev.failOn = commands[2]
			}
			dir := t.TempDir()
			guard := testGuard(t)
			run := func() (deploy.Attempt, error) {
				j, err := testJournals(t, nboot.VersionedDir(dir)).OpenExecutions()
				if err != nil {
					t.Fatal(err)
				}
				defer j.Close()
				d := deploy.New(dev.open, deploy.Options{Guard: guard, Writer: fixed(commands), Journal: j, Now: func() time.Time { return now }})
				return d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: review, Confirm: review.Digest(),
					Publication: &deploy.Publication{Name: "edge", Snapshot: func(_ context.Context, fw *firemon.Firewall, raw string, at time.Time, persistence deploy.Phase) error {
						if fw == nil || raw != dev.text || raw == text || dev.saves != 1 || !at.Equal(now) || persistence != tt.wantPersistence {
							t.Fatal("snapshot did not receive the verified running configuration and persistence outcome")
						}
						if tt.name == "snapshot failed" {
							return errors.New("snapshot store unavailable")
						}
						return nil
					}},
				})
			}
			r, err := run()
			if (err == nil) != (tt.name == "verified") || r.Persistence != tt.wantPersistence || r.Snapshot != tt.wantSnapshot {
				t.Fatalf("initial execution: %+v, %v", r, err)
			}
			if tt.name != "partially sent" && (r.Readback != deploy.Confirmed || r.Writes != deploy.Confirmed) {
				t.Fatalf("missing device evidence: %+v", r)
			}
			assertOfflineReceipt(t, reviewPath, dir, tt.repeatErr == nil, tt.wantPersistence, tt.wantSnapshot)
			n, saves := len(dev.writes), dev.saves
			repeated, err := run()
			if !errors.Is(err, tt.repeatErr) || !repeated.Previous || len(dev.writes) != n || dev.saves != saves {
				t.Fatalf("replayed %s: writes %d/%d, saves %d/%d, receipt %+v, error %v", tt.name, len(dev.writes), n, dev.saves, saves, repeated, err)
			}
		})
	}
}

func TestDeployer_BindsPhysicalTargetAndRole(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	target := labDevice
	for _, tt := range []struct {
		name     string
		role     firemon.HARole
		mismatch bool
	}{
		{"unknown active member", firemon.HARoleUnknown, false},
		{"standby", firemon.HARoleStandby, false},
		{"different management address", firemon.HARoleActive, true},
		{"different open session", firemon.HARoleActive, false},
		{"active", firemon.HARoleActive, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reviewTarget := target
			if tt.mismatch {
				reviewTarget.Mgmt = netip.MustParseAddr("192.0.2.2")
				reviewTarget.ID = reviewTarget.Mgmt.String()
			}
			_, review := sealedAccess(t, text, plan, reviewTarget, true)
			dev := &device{text: text, role: tt.role}
			if tt.name == "different open session" {
				dev.identity = target
				dev.identity.Mgmt = netip.MustParseAddr("192.0.2.3")
			}
			d := deploy.New(dev.open, deploy.Options{Writer: fixed(commands), Journal: newJournal(t), Guard: testGuard(t), Now: func() time.Time { return now }})
			r, err := d.Deploy(t.Context(), deploy.Request{Device: target, Plan: plan, Review: review, Confirm: review.Digest()})
			if tt.name == "active" {
				if err != nil || dev.saves != 1 || r.ReviewDigest != review.Digest() || r.Role != firemon.HARoleActive {
					t.Fatalf("approved active device: %+v, %v", r, err)
				}
				return
			}
			if err == nil || len(dev.writes) != 0 || dev.saves != 0 {
				t.Fatalf("issued a change to %s: %+v, %v", tt.name, r, err)
			}
		})
	}
}

func TestDeployer_HoldsLeaseDuringSave(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, cmds := planFor(t, text)
	guard := testGuard(t)
	entered, release := make(chan struct{}), make(chan struct{})
	dev := &device{text: text, beforeSave: func(ctx context.Context) {
		close(entered)
		select {
		case <-ctx.Done():
		case <-release:
		}
	}}
	d := deploy.New(dev.open, deploy.Options{Guard: guard, Journal: newJournal(t), Writer: fixed(cmds), Now: func() time.Time { return now }})
	req := approved(t, plan, labDevice, fixed(cmds))
	done := make(chan error, 1)
	go func() { _, err := d.Deploy(t.Context(), req); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("initial execution did not reach save: %v", err)
	case <-t.Context().Done():
		t.Fatal("save did not start")
	}
	// An independent journal must still contend for the physical lease.
	other := deploy.New(dev.open, deploy.Options{Guard: guard, Journal: newJournal(t), Writer: fixed(cmds), Now: func() time.Time { return now }})
	_, err := other.Deploy(t.Context(), req)
	close(release)
	if !errors.Is(err, lease.ErrHeld) {
		t.Errorf("concurrent save: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if dev.saves != 1 || len(dev.writes) != len(cmds) {
		t.Fatalf("writes=%d, saves=%d", len(dev.writes), dev.saves)
	}
}

// A useful partial suggestion must never acquire a device or send commands as
// a complete work order, even when its independent changes are verified.
func TestDeployer_RefusesPartlyProvedWorkOrder(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, _ := planFor(t, text)
	d := deploy.New(nil, deploy.Options{})
	for _, tt := range []struct {
		name   string
		mutate func(*design.Plan)
	}{
		{"conflict status", func(p *design.Plan) { p.Status = design.StatusConflict }},
		{"indeterminate status", func(p *design.Plan) { p.Status = design.StatusIndeterminate }},
		{"pending traffic", func(p *design.Plan) { p.Unknown = []string{"unknown zone"} }},
		{"unresolved deny", func(p *design.Plan) { p.Conflicts = []design.Conflict{{RuleID: "deny-A"}} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			partial := *p
			tt.mutate(&partial)
			_, err := d.Deploy(t.Context(), deploy.Request{Plan: &partial, Device: labDevice})
			if !errors.Is(err, deploy.ErrIncompletePlan) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestDeployer_JournalFailureBeforeFirstWrite(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	p, cmds := planFor(t, text)
	dev := &device{text: text}
	j := &journal{Executions: historyFor(t, t.TempDir()), failFirstIntent: true}
	d := deploy.New(dev.open, deploy.Options{Writer: fixed(cmds), Journal: j, Guard: testGuard(t), Now: func() time.Time { return now }})
	req := approved(t, p, labDevice, fixed(cmds))
	var publications int
	req.Publication = &deploy.Publication{Begin: func(context.Context, *firemon.Firewall, string, time.Time, time.Time) error {
		publications++
		return nil
	}}
	r, err := d.Deploy(t.Context(), req)
	if err == nil || r.Writes != deploy.Skipped || r.Record.Sent() || dev.saves != 0 || len(dev.writes) != 0 || publications != 0 {
		t.Fatalf("first attempt: phase %s, publications %d, writes %d, error %v", r.Writes, publications, len(dev.writes), err)
	}
	r, err = d.Deploy(t.Context(), req)
	if err != nil || r.Previous || r.Persistence != deploy.Confirmed || dev.saves != 1 || publications != 1 {
		t.Fatalf("retry of unsent intent: %+v, %v", r, err)
	}
}

func TestDeployer_LiveHARequiresActive(t *testing.T) {
	t.Parallel()
	text := fixture(t) + "\nha cluster 1\nexit\n"
	plan, cmds := planFor(t, text)
	dev := &device{text: text}
	d := deploy.New(dev.open, deploy.Options{Writer: fixed(cmds), Journal: newJournal(t), Guard: testGuard(t), Now: func() time.Time { return now }})
	_, err := d.Deploy(t.Context(), approved(t, plan, labDevice, fixed(cmds)))
	if err == nil || len(dev.writes) != 0 || dev.saves != 0 {
		t.Fatalf("unconfirmed HA member: %d writes, %d saves, %v", len(dev.writes), dev.saves, err)
	}
}

func TestDeployer_HAFailoverBeforeSave(t *testing.T) {
	t.Parallel()
	text := fixture(t) + "\nha cluster 1\nexit\n"
	plan, cmds := planFor(t, text)
	dev := &device{text: text, role: firemon.HARoleActive, readbackRole: firemon.HARoleStandby}
	d := deploy.New(dev.open, deploy.Options{Writer: fixed(cmds), Journal: newJournal(t), Guard: testGuard(t)})
	req := approved(t, plan, labDevice, fixed(cmds))
	r, err := d.Deploy(t.Context(), req)
	if err == nil || dev.saves != 0 || r.Role != firemon.HARoleStandby || r.Readback != deploy.Confirmed || r.Persistence != deploy.Skipped {
		t.Fatalf("lost role before save: role %s, readback %s, persistence %s, saves %d, error %v", r.Role, r.Readback, r.Persistence, dev.saves, err)
	}
	r, err = d.Deploy(t.Context(), req)
	if !errors.Is(err, deploy.ErrUnconfirmedExecution) || !r.Previous || dev.saves != 0 || len(dev.writes) != len(cmds) {
		t.Errorf("repeated execution after failover: saves %d, writes %d, error %v", dev.saves, len(dev.writes), err)
	}
}

func TestDeployer_ChecksPlatformOfTheReadback(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, cmds := planFor(t, text)
	target := labDevice
	target.Platform = firemon.VendorPaloAlto.PlatformKey()
	dev := &device{text: text, identity: target}
	d := deploy.New(dev.open, deploy.Options{Writer: fixed(cmds), Journal: newJournal(t), Guard: testGuard(t)})
	r, err := d.Deploy(t.Context(), approved(t, plan, target, fixed(cmds)))
	if err == nil || r.Record.Sent() || len(dev.writes) != 0 || dev.saves != 0 {
		t.Errorf("sent StoneOS instructions to a session claiming PAN-OS: writes %d, saves %d, error %v", len(dev.writes), dev.saves, err)
	}
}

// The second physical read and role check occur immediately before the only commit.
type changedCandidate struct {
	*candidateBatch
	reads int
	drift bool
}

func (s *changedCandidate) Read(ctx context.Context) (*firemon.Firewall, error) {
	s.reads++
	if s.reads == 2 && (!s.locked || !s.checked) {
		return nil, errors.New("candidate recheck did not hold isolation")
	}
	fw, err := s.candidateBatch.Read(ctx)
	if err == nil && s.drift && s.reads == 2 {
		cfg := fw.Config()
		cfg.Hostname = "independent-change"
		return firemon.Compile(cfg)
	}
	return fw, err
}
func (s *changedCandidate) Role(context.Context) (firemon.HARole, error) {
	if !s.drift && s.reads == 2 {
		return firemon.HARoleStandby, nil
	}
	return firemon.HARoleActive, nil
}
func TestDeployer_RechecksBeforeCandidateSubmission(t *testing.T) {
	t.Parallel()
	for _, drift := range []bool{false, true} {
		root := t.TempDir()
		p, dev := nativeFixture(t, root)
		s := &changedCandidate{candidateBatch: dev, drift: drift}
		guard := testGuard(t)
		connect := func(bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
			return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
				return run(ctx, s), nil
			}, guard, nil, nil
		}
		r, err := workflow.RunChange(t.Context(), testJournals(t, root), p, "", p.Document.Digest(), "", connect, func() time.Time { return now })
		if !r.CandidateBatch || err == nil || errors.Is(err, deploy.ErrDrift) != drift || s.reads != 2 || s.calls != 0 || s.closed != 1 || r.MayHaveWritten() || r.Record.Acked != 0 {
			t.Fatalf("drift %t, reads %d, commits %d, receipt %+v, error %v", drift, s.reads, s.calls, r, err)
		}
		history, err := testJournals(t, root).OpenExecutions()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = history.Close() })
		if _, found, err := deploy.PreviousReview(t.Context(), history, p.Document); found || err != nil {
			t.Fatalf("unsent candidate reported as a write: %t %v", found, err)
		}
	}
}

// A site-supplied writer can produce a script even when the platform's
// renderer refuses it. Precheck must independently protect the live scope.
func TestDeployerChecksPolicyNamespace(t *testing.T) {
	t.Parallel()
	cfg, err := paloalto.New(paloalto.Options{}).ParseContext(t.Context(), "set vsys vsys2 zone inside network layer3 ethernet1/1")
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{}
	in.Dst, _ = traffic.ParseAddressSet("192.0.2.20")
	in.Service, _ = traffic.ParseServiceSet("tcp/22")
	bp, err := design.New(fw, design.Options{Now: func() time.Time { return now }, Naming: paloalto.Naming(), Capabilities: paloalto.Capabilities()}).PlanBlock(in)
	if err != nil || !bp.Ready() || bp.VirtualSystem != "vsys2" {
		t.Fatalf("expected a change for vsys2: %v", err)
	}
	target := labDevice
	target.Platform = fw.Vendor().PlatformKey()
	s := &runningConfigSession{device: &device{identity: target}, running: fw}
	open := func(ctx context.Context, f func(context.Context, deploy.Session) error) (error, error) {
		return f(ctx, s), nil
	}
	writer := fixed([]string{"set address web ip-netmask 192.0.2.20", "commit"})
	d := deploy.New(open, deploy.Options{Writer: writer, Journal: newJournal(t), Guard: testGuard(t)})
	r, err := d.Deploy(t.Context(), approved(t, bp.Plan, target, writer))
	if failure.Primary(err) != failure.CodeInvalid || r.Record.Stage != apply.StagePrecheck || r.Record.Sent() || len(s.writes) != 0 || s.saves != 0 {
		t.Fatalf("non-default scope reached device changes: writes %d, saves %d, error %v", len(s.writes), s.saves, err)
	}
}

type runningConfigSession struct {
	*device
	running *firemon.Firewall
}

func (s *runningConfigSession) Read(context.Context) (*firemon.Firewall, error) {
	return s.running, nil
}

func (s *runningConfigSession) Commit(context.Context, []string) error {
	return errors.New("unexpected candidate commit")
}
func (s *runningConfigSession) CommitState() (bool, bool, bool) { return true, false, false }
