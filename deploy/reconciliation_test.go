package deploy_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
)

// A readback pointer must never authorize another write without its actual
// verification. Exercise recovery from inconsistent copies of local evidence.
func TestRetryRequiresBoundReadback(t *testing.T) {
	t.Parallel()
	for _, fixtureName := range []string{"stale observed baseline", "missing verification receipt"} {
		t.Run(fixtureName, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			raw := fixture(t)
			plan, commands := planFor(t, raw)
			approval, _ := issueForTest(t, root, firemon.VendorHillstone, raw, plan)
			dev := &device{text: raw}
			j := historyFor(t, root)
			d := deploy.New(dev.open, deploy.Options{Guard: testGuard(t), Writer: fixed(commands), Journal: j, Now: func() time.Time { return now }})
			req := deploy.Request{Plan: plan, Device: labDevice, Review: approval.Document, Confirm: approval.Document.Digest()}
			initial, err := d.Deploy(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if fixtureName == "missing verification receipt" {
				dev.text = raw
			}
			read, err := d.Verify(t.Context(), req, initial.ID)
			if err != nil && !errors.Is(err, deploy.ErrNotApplied) {
				t.Fatal(err)
			}
			if fixtureName == "missing verification receipt" {
				if err := os.Remove(filepath.Join(root, "attempts", read.ID, "result.json")); err != nil {
					t.Fatal(err)
				}
			} else {
				files, err := filepath.Glob(filepath.Join(root, "reconciliations", "*.json"))
				if err != nil || len(files) != 1 {
					t.Fatalf("reconciliation files: %v %v", files, err)
				}
				v := deploy.Reconciliation{Attempt: read.ID, Observed: approval.Document.Baseline()}
				body, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(files[0], body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := len(dev.writes)
			dev.text = raw
			if _, err := d.Deploy(t.Context(), req); err == nil || len(dev.writes) != before {
				t.Fatalf("unbound verification triggered %d additional writes: %v", len(dev.writes)-before, err)
			}
		})
	}
}
