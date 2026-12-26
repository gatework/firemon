package deploy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/vendors/hillstone"
)

func TestReconcileSavedExpiredWindow(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"confirmed save", "missing save", "configuration changed"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			root, raw, at := t.TempDir(), fixture(t), now
			clock := func() time.Time { return at }
			plain, _ := planFor(t, raw)
			_, fw := issueForTest(t, root, firemon.VendorHillstone, raw, plain)
			in := plain.Intent
			in.Until = now.Add(time.Hour)
			plan, err := design.New(fw, design.Options{Now: clock, Capabilities: hillstone.Capabilities()}).Plan(in)
			if err != nil {
				t.Fatal(err)
			}
			p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
			dev := &device{text: raw}
			if scenario == "missing save" {
				dev.saveErr = errors.New("no acknowledgement")
			}
			j := historyFor(t, root)
			closeErr := errors.New("lost before closing")
			opener := func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
				return run(ctx, dev), closeErr
			}
			d := deploy.New(opener, deploy.Options{Guard: testGuard(t), Writer: fixedCommandScript(p.Document), Journal: j, Now: clock})
			req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest()}
			original, err := d.Deploy(t.Context(), req)
			if err == nil || !original.MayHaveWritten() {
				t.Fatalf("expected interrupted settlement: %v", err)
			}
			if scenario == "configuration changed" {
				dev.text += "\naddress \"another\"\n ip 192.0.2.11/32\nexit\n"
			}
			n := len(dev.writes)
			closeErr = nil
			at = in.Until
			check, err := d.Verify(t.Context(), req, original.ID)
			pending, pendingErr := j.Pending(t.Context(), labDevice.Mgmt)
			confirmed := scenario == "confirmed save"
			if pendingErr != nil || (err == nil) != confirmed || check.WindowExpired != confirmed || (pending == "") != confirmed {
				t.Fatalf("expired=%t pending=%q verify=%v storage=%v", check.WindowExpired, pending, err, pendingErr)
			}
			if check.Record.Sent() || len(dev.writes) != n {
				t.Fatal("verification wrote to the device")
			}
			if repeat, err := d.Deploy(t.Context(), req); len(dev.writes) != n || confirmed && (err != nil || !repeat.Previous || !repeat.WindowExpired) {
				t.Fatalf("expired repeat: previous=%t expired=%t err=%v", repeat.Previous, repeat.WindowExpired, err)
			}
		})
	}
}

func TestReconcilePublishedReadback(t *testing.T) {
	t.Parallel()
	root, raw := t.TempDir(), fixture(t)
	plan, commands := planFor(t, raw)
	p, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
	dev := &device{text: raw}
	j := historyFor(t, root)
	d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: j, Now: func() time.Time { return now }})
	failure := errors.New("missing storage")
	publish := func(context.Context, *firemon.Firewall, string, time.Time, deploy.Phase) error { return failure }
	req := deploy.Request{Plan: plan, Device: labDevice, Review: p.Document, Confirm: p.Document.Digest(), Publication: &deploy.Publication{Name: "edge", Environment: "lab", Snapshot: publish, Archive: publish, Index: publish}}
	original, err := d.Deploy(t.Context(), req)
	if !errors.Is(err, deploy.ErrSnapshot) || original.Persistence != deploy.Confirmed {
		t.Fatalf("missing failed publication: %v", err)
	}
	n := len(dev.writes)
	failure = nil
	req.Publication.Name = "other"
	if _, err := d.Verify(t.Context(), req, original.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deploy.PreviousReview(t.Context(), j, p.Document); !errors.Is(err, deploy.ErrSnapshot) {
		t.Fatalf("recovered a different snapshot: %v", err)
	}
	req.Publication.Name = "edge"
	if _, err := d.Verify(t.Context(), req, original.ID); err != nil {
		t.Fatal(err)
	}
	repeat, err := d.Deploy(t.Context(), req)
	if err != nil || !repeat.Previous || repeat.Snapshot != deploy.Confirmed || repeat.Archive != deploy.Confirmed || repeat.ObjectIndex != deploy.Confirmed || len(dev.writes) != n {
		t.Fatalf("did not recover published destinations: %+v %v", repeat.Reconciliation, err)
	}
	historical, err := j.Attempt(t.Context(), original.ID)
	if err != nil || historical.Snapshot != deploy.Failed {
		t.Fatalf("original changed: %v", err)
	}
}
