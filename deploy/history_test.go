package deploy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	netjournal "github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/firemon"

	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
)

func sealedAccess(t *testing.T, text string, plan *design.Plan, target ndevice.Device, active bool) (string, *planfile.Document) {
	t.Helper()
	p, err := platform.For(firemon.VendorHillstone, platform.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := p.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := planfile.Seal(fw, p, plan, target, change.Meta{Created: now, Ticket: plan.Intent.Name}, active)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "review.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return path, doc
}

// Keep the CLI's receipt index and configuration inside the current test.
func historyEnvironment(t *testing.T) map[string]string {
	t.Helper()
	home := t.TempDir()
	return map[string]string{
		"HOME":                 home,
		"GATEWORK_CONFIG_HOME": filepath.Join(home, "config"),
		"GATEWORK_DATA_HOME":   filepath.Join(home, "data"),
	}
}

// The CLI has no credentials or transport in this invocation. Every prior
// outcome, including a partial device write, must be available before SSH.
func assertOfflineReceipt(t *testing.T, reviewPath, dir string, success bool, persist, snapshot deploy.Phase) {
	t.Helper()
	var out, stderr bytes.Buffer
	raw, err := os.ReadFile(reviewPath)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	code := cli.Run(t.Context(), []string{"change", "--apply", string(doc.Digest()), "--plan-file", reviewPath, "--confirm", string(doc.Digest()), "--no-settings", "--json", "--journal", dir}, cli.Deps{
		Environ: historyEnvironment(t), Stdout: &out, Stderr: &stderr, Getenv: func(string) string { return "" }, Now: func() time.Time { return now },
	})
	var result struct {
		Result struct {
			deploy.Attempt
			Script change.Script `json:"script"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("reading historical CLI receipt: %v, %s", err, stderr.String())
	}
	r := result.Result
	if (code == cli.ExitOK) != success || !r.Previous || r.Persistence != persist || r.Snapshot != snapshot || len(result.Result.Script.Commands) == 0 {
		t.Fatalf("historical receipt %v, code %d, %s", r, code, stderr.String())
	}
}

func TestLegacyBatchPreventsRepeatWrite(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	path, review := sealedAccess(t, text, plan, labDevice, false)
	dir := t.TempDir()
	batch, err := store.NewBatch(bootstrap.VersionedDir(dir), now)
	if err != nil {
		t.Fatal(err)
	}
	old, err := netjournal.Open(batch.Root(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	sum := evidence.DigestString(strings.Join(commands, "\n"))
	id := "firemon-" + string(sum)[:16]
	pending := 1
	rec := apply.Record{Identity: apply.Identity{PlanID: id, Device: labDevice, PlanDigest: sum, Baseline: review.Baseline()},
		Commands: commands, Pending: &pending, Acked: 1, Status: apply.StatusUncertain}
	if err := old.Execution(id, labDevice.ID).Write(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	history := historyFor(t, bootstrap.VersionedDir(dir))
	// An unsuccessful invocation under another inventory ID left a newer
	// receipt without physical writes. It cannot clear the older batch.
	unsent := &device{text: text, role: firemon.HARoleStandby}
	memory := newJournal(t)
	dry := deploy.New(unsent.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: memory})
	r, err := dry.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: review, Confirm: review.Digest()})
	if err == nil || r.MayHaveWritten() {
		t.Fatal("unwritten receipt fixture changed the device")
	}
	r.Record.Identity.Device.ID = "different-inventory-alias"
	if err := history.SaveReceipt(t.Context(), r.Receipt); err != nil {
		t.Fatal(err)
	}
	assertOfflineReceipt(t, path, dir, false, deploy.Unconfirmed, deploy.Skipped)
	open := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
		t.Fatal("old write was sent again")
		return nil, nil
	}
	d := deploy.New(open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: history})
	r, err = d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: review, Confirm: review.Digest()})
	if !errors.Is(err, deploy.ErrUnconfirmedExecution) || !r.Previous || r.Record.Identity.PlanID != id || r.Record.Acked != 1 {
		t.Fatalf("lost command history: %+v, %v", r, err)
	}
}

func TestLegacyWriteBlocksDifferentApproval(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	_, review := sealedAccess(t, text, plan, labDevice, false)
	for _, tc := range []struct {
		name                        string
		batch, receipt, otherDevice bool
	}{
		{name: "receipt from an older SDK", receipt: true},
		{name: "orphaned command journal"},
		{name: "timestamped batch", batch: true},
		{name: "another physical device", receipt: true, otherDevice: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			j := historyFor(t, dir)
			legacy := labDevice
			legacy.ID = "previous-alias"
			if tc.otherDevice {
				legacy.Mgmt = netip.MustParseAddr("192.0.2.17")
			}
			sum := evidence.DigestString("different wire")
			id := "firemon-" + string(sum)[:16]
			pending := 1
			rec := apply.Record{Identity: apply.Identity{PlanID: id, Device: legacy, PlanDigest: sum, Baseline: evidence.DigestString("previous baseline")},
				Status: apply.StatusUncertain, Commands: []string{"first", "second"}, Pending: &pending, Acked: 1}
			switch {
			case tc.receipt:
				if err := j.SaveReceipt(t.Context(), deploy.Receipt{Record: rec, Writes: deploy.Partial}); err != nil {
					t.Fatal(err)
				}
			case tc.batch:
				b, err := store.NewBatch(dir, now)
				if err != nil {
					t.Fatal(err)
				}
				if err := historyFor(t, b.Root()).Execution(id, legacy.ID).Write(t.Context(), rec); err != nil {
					t.Fatal(err)
				}
			default:
				if err := j.Execution(id, legacy.ID).Write(t.Context(), rec); err != nil {
					t.Fatal(err)
				}
			}
			var opened bool
			open := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
				opened = true
				return errors.New("end of preflight"), nil
			}
			d := deploy.New(open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: j})
			_, err := d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: labDevice, Review: review, Confirm: review.Digest()})
			if opened != tc.otherDevice || errors.Is(err, deploy.ErrUnconfirmedExecution) == tc.otherDevice {
				t.Fatalf("opened %t, err %v", opened, err)
			}
		})
	}
}

func TestPhysicalReceiptAcrossInventoryAliases(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	first := labDevice
	first.ID = "inventory-edge"
	other := labDevice
	other.ID = "standalone-edge"
	dev := &device{text: text, identity: first, failOn: commands[2]}
	root := t.TempDir()
	journal, err := testJournals(t, root).OpenExecutions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	guard := testGuard(t)
	guard.Authorize = func(target ndevice.Device) error {
		if target.ID != first.ID && target.ID != other.ID {
			t.Errorf("lost inventory identity at authorization: %s", target.ID)
		}
		return nil
	}
	d := deploy.New(dev.open, deploy.Options{Guard: guard, Writer: fixed(commands), Journal: journal})
	r, err := d.Deploy(t.Context(), approved(t, plan, first, fixed(commands)))
	if err == nil || !r.Record.Sent() {
		t.Fatalf("expected a partial device write: %v", err)
	}
	open := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
		t.Error("the same physical device was opened again under another alias")
		return errors.New("unexpected retry"), nil
	}
	d = deploy.New(open, deploy.Options{Guard: guard, Writer: fixed(commands), Journal: journal})
	r, err = d.Deploy(t.Context(), approved(t, plan, other, fixed(commands)))
	if !errors.Is(err, deploy.ErrUnconfirmedExecution) || !r.Previous || r.Record.Identity.Device.ID != labDevice.ID {
		t.Errorf("lost physical receipt: previous %t, id %s, error %v", r.Previous, r.Record.Identity.Device.ID, err)
	}
}

func TestReviewedIPv6Deployment(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, cmds := planFor(t, text)
	for _, host := range []string{"::1", "fe80::1%en0", "::ffff:192.0.2.1"} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			target := ndevice.Device{ID: host, Mgmt: netip.MustParseAddr(host), Platform: labDevice.Platform}
			path, review := sealedAccess(t, text, plan, target, false)
			dir := t.TempDir()
			journal := historyFor(t, bootstrap.VersionedDir(dir))
			dev := &device{text: text, identity: target}
			d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(cmds), Journal: journal})
			r, err := d.Deploy(t.Context(), deploy.Request{Plan: plan, Device: target, Review: review, Confirm: review.Digest()})
			if err != nil || r.Persistence != deploy.Confirmed || r.Record.Identity.Device.ID != review.Target().ID {
				t.Fatalf("IPv6 management target %s: persistence %s, %v", host, r.Persistence, err)
			}
			assertOfflineReceipt(t, path, dir, true, deploy.Confirmed, deploy.Skipped)
		})
	}
}

// Older SDK callers filed both receipts and command journals under an inventory ID.
func TestReviewedHistoryWithOlderInventoryID(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, commands := planFor(t, text)
	path, review := sealedAccess(t, text, plan, labDevice, false)
	dev := &device{text: text}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: newJournal(t)})
	r, err := d.Deploy(t.Context(), deploy.Request{Device: labDevice, Plan: plan, Review: review, Confirm: review.Digest()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	history := historyFor(t, bootstrap.VersionedDir(dir))
	r.Record.Identity.Device.ID = "earlier-inventory-id"
	if err := history.SaveReceipt(t.Context(), r.Receipt); err != nil {
		t.Fatal(err)
	}
	assertOfflineReceipt(t, path, dir, true, deploy.Confirmed, deploy.Skipped)

	// Reissuing the same forward writes with active-member approval changes
	// the review. Present the original execution without attributing this
	// artifact's rollback or approval to it.
	otherPath, other := sealedAccess(t, text, plan, labDevice, true)
	prior, found, err := deploy.PreviousReview(t.Context(), history, other)
	if !errors.Is(err, deploy.ErrReviewMismatch) || !found || !prior.Previous || prior.ReviewDigest != review.Digest() {
		t.Errorf("matched the wrong approval: found %t, error %v", found, err)
	}
	var out, stderr bytes.Buffer
	code := cli.Run(t.Context(), []string{"change", "--apply", string(other.Digest()), "--plan-file", otherPath, "--confirm", string(other.Digest()), "--no-settings", "--json", "--journal", dir},
		cli.Deps{Environ: historyEnvironment(t), Stdout: &out, Stderr: &stderr, Getenv: func(string) string { return "" }})
	var result struct {
		Result struct {
			deploy.Attempt
			Script change.Script `json:"script"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || code == cli.ExitOK || result.Result.ReviewDigest != review.Digest() ||
		len(result.Result.Script.Commands) != len(commands) || len(result.Result.Script.Rollback) != 0 {
		t.Errorf("reissued review: code %d, rollback length %d, error %v", code, len(result.Result.Script.Rollback), err)
	}
}

func TestPreviousReviewNeedsCompleteEvidence(t *testing.T) {
	t.Parallel()
	text := fixture(t)
	plan, cmds := planFor(t, text)
	reviewPath, review := sealedAccess(t, text, plan, labDevice, false)
	dev := &device{text: text}
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(cmds), Journal: newJournal(t)})
	r, err := d.Deploy(t.Context(), deploy.Request{Device: labDevice, Plan: plan, Review: review, Confirm: review.Digest()})
	if err != nil {
		t.Fatal(err)
	}
	// A durable CLI receipt with a valid but different digest must report
	// its previous physical write even when no SSH credentials are available.
	dir := t.TempDir()
	diskHistory := historyFor(t, bootstrap.VersionedDir(dir))
	different := r.Receipt
	different.Record.Observed = review.Baseline()
	if err := diskHistory.SaveReceipt(t.Context(), different); err != nil {
		t.Fatal(err)
	}
	assertOfflineReceipt(t, reviewPath, dir, false, deploy.Confirmed, deploy.Skipped)
	for _, tt := range []struct {
		name string
		omit func(*deploy.Receipt)
		want error
	}{
		{"missing readback phase", func(r *deploy.Receipt) { r.Readback = "" }, deploy.ErrUnconfirmedExecution},
		{"missing observed fingerprint", func(r *deploy.Receipt) { r.Record.Observed = "" }, deploy.ErrUnconfirmedExecution},
		{"different observed configuration", func(r *deploy.Receipt) { r.Record.Observed = review.Baseline() }, deploy.ErrUnconfirmedExecution},
		{"incomplete command acknowledgement", func(r *deploy.Receipt) { r.Record.Acked-- }, deploy.ErrUnconfirmedExecution},
		{"truncated log and matching acknowledgement", func(r *deploy.Receipt) {
			r.Record.Commands = r.Record.Commands[:1]
			r.Record.Acked = 1
		}, deploy.ErrUnconfirmedExecution},
		{"reordered command log", func(r *deploy.Receipt) {
			lines := r.Record.Commands
			lines[0], lines[1] = lines[1], lines[0]
		}, deploy.ErrUnconfirmedExecution},
		{"missing all acknowledgements", func(r *deploy.Receipt) { r.Record.Acked = 0 }, deploy.ErrUnconfirmedExecution},
		{"contradictory write phase", func(r *deploy.Receipt) { r.Writes = deploy.Skipped }, deploy.ErrUnconfirmedExecution},
		{"unknown snapshot phase", func(r *deploy.Receipt) { r.Snapshot = "" }, deploy.ErrSnapshot},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			prior := r.Receipt
			prior.Record.Commands = slices.Clone(r.Record.Commands)
			tt.omit(&prior)
			history := &journal{Executions: historyFor(t, t.TempDir()), receipt: prior, hasReceipt: true}
			got, found, err := deploy.PreviousReview(t.Context(), history, review)
			if !errors.Is(err, tt.want) || !found || !got.Previous {
				t.Errorf("unsubstantiated receipt: found %t, error %v", found, err)
			}
			open := func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
				t.Fatal("incomplete physical write history was retried")
				return nil, nil
			}
			live := deploy.New(open, deploy.Options{Guard: testGuard(t), Writer: fixed(cmds), Journal: history})
			attempt, err := live.Deploy(t.Context(), deploy.Request{Device: labDevice, Plan: plan, Review: review, Confirm: review.Digest()})
			if !errors.Is(err, tt.want) || !attempt.Previous {
				t.Errorf("live check: previous %t, error %v", attempt.Previous, err)
			}
		})
	}
}

// scriptApproval models a separately reviewed SDK script, including sensitivity flags.
type scriptApproval struct {
	Physical      ndevice.Device
	Before, After evidence.Digest
	Wire          change.Script
}

func (s scriptApproval) CheckModel() error                                   { return nil }
func (s scriptApproval) CheckTarget(ndevice.Device) error                    { return nil }
func (s scriptApproval) ReviewedAt() time.Time                               { return now }
func (s scriptApproval) RequiredPublication() (snapshot, environment string) { return "", "" }
func (s scriptApproval) ScopeDigest() evidence.Digest                        { return "" }
func (s scriptApproval) DeploymentProfile() firemon.DeploymentProfile {
	for _, v := range platform.Vendors() {
		if v.PlatformKey() == s.Physical.Platform {
			return platform.DeploymentFor(v)
		}
	}
	return firemon.DeploymentProfile{}
}
func (s scriptApproval) Target() ndevice.Device    { return s.Physical }
func (s scriptApproval) Baseline() evidence.Digest { return s.Before }
func (s scriptApproval) Expected() evidence.Digest { return s.After }
func (s scriptApproval) Script() change.Script     { return s.Wire }
func (s scriptApproval) RequireActive() bool       { return false }
func (s scriptApproval) Digest() evidence.Digest {
	b, _ := json.Marshal(s)
	return evidence.DigestOf(b)
}

func approved(t *testing.T, p *design.Plan, target ndevice.Device, w deploy.Writer) deploy.Request {
	t.Helper()
	wire, err := w.Script(p)
	if err != nil {
		t.Fatal(err)
	}
	physical := target.Clone()
	physical.ID = firemon.ManagementID(target.Mgmt)
	r := scriptApproval{Physical: physical, Before: evidence.Digest(p.Baseline), After: evidence.Digest(p.ExpectedFingerprint()), Wire: wire}
	return deploy.Request{Plan: p, Device: target, Review: r, Confirm: r.Digest()}
}

func TestExecutionRequiresConfirmedReview(t *testing.T) {
	t.Parallel()
	raw := fixture(t)
	p, commands := planFor(t, raw)
	_, doc := sealedAccess(t, raw, p, labDevice, false)
	d := deploy.New(func(context.Context, func(context.Context, deploy.Session) error) (error, error) {
		t.Fatal("opened without confirmed approval")
		return nil, nil
	}, deploy.Options{Writer: fixed(commands), Guard: testGuard(t), Journal: newJournal(t)})
	for _, req := range []deploy.Request{
		{Plan: p, Device: labDevice, Confirm: doc.Digest()},
		{Plan: p, Device: labDevice, Review: doc},
		{Plan: p, Device: labDevice, Review: doc, Confirm: evidence.DigestString("other approval")},
	} {
		if _, err := d.Deploy(t.Context(), req); !errors.Is(err, deploy.ErrReviewMismatch) {
			t.Fatal(err)
		}
	}
}
