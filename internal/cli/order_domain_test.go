package cli

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

func TestWorkOrderIntegrityAndReferences(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	hash := evidence.DigestOf([]byte("fingerprint"))
	order := workOrder{Model: firemon.ModelVersion, Created: time.Now().UTC(), Members: []orderMember{{Cluster: "edge", Vendor: firemon.VendorHillstone, Device: inventory.Device{Host: "192.0.2.1", Evaluated: true, Evidence: inventory.Evidence{Fingerprint: string(hash)}}, Expected: hash, File: "review.json", Digest: hash}}, Rows: []orderRow{{Ticket: ticket{Line: 1}, Hops: []orderHop{{Cluster: "edge"}}}}}
	dir := t.TempDir()
	write := func() string {
		t.Helper()
		data, err := json.Marshal(order)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, string(evidence.DigestOf(data))+".order")
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := write()
	if _, err := readOrder(ctx, path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOrder(ctx, path); err == nil || !strings.Contains(err.Error(), "摘要") {
		t.Fatal(err)
	}
	order.Members[0].File = "../other.json"
	if _, err := readOrder(ctx, write()); err == nil {
		t.Fatal("accepted external reference")
	}
	order.Members[0].File = "review.json"
	order.Rows[0].DependencyLines = []int{2}
	if _, err := readOrder(ctx, write()); err == nil {
		t.Fatal("accepted missing prerequisite")
	}
}

type reviewedReceipt struct{ saved deploy.Receipt }

func (j reviewedReceipt) Receipt(_ context.Context, id apply.Identity) (deploy.Receipt, bool, error) {
	r := j.saved
	r.Record.Identity = id
	return r, true, nil
}

func TestOrderRequiresPersistenceDespiteMatchingRunningPolicy(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	for _, vendor := range []firemon.Vendor{firemon.VendorHillstone, firemon.VendorPaloAlto} {
		t.Run(vendor.String(), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			platform, err := bootstrap.Lookup(vendor, time.UTC, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join("../../vendors", vendor.String(), "testdata/basic.conf"))
			if err != nil {
				t.Fatal(err)
			}
			source := workflow.Source{Platform: platform, Now: func() time.Time { return at }}
			before, err := source.Parse(ctx, string(raw))
			if err != nil {
				t.Fatal(err)
			}
			var in design.Intent
			if err := json.Unmarshal([]byte(`{"src":"10.0.5.0/24","dst":"172.16.0.40","service":"tcp/8443","name":"T-23"}`), &in); err != nil {
				t.Fatal(err)
			}
			plan, err := design.New(before.Firewall, design.Options{Naming: platform.Naming, Capabilities: platform.Capabilities, Now: source.Now}).PlanContext(ctx, in)
			if err != nil || !plan.Ready() {
				t.Fatalf("plan %v: %v", plan, err)
			}
			after, err := plan.ApplyTo(before.Firewall)
			if err != nil {
				t.Fatal(err)
			}
			target := device.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: vendor.PlatformKey()}
			envelope, err := planfile.SealContext(ctx, before.Firewall, platform, plan, target, change.Meta{Created: at}, false)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "member.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			doc, err := planfile.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			member := orderMember{Cluster: "edge", File: filepath.Base(path), Device: inventory.Device{Host: target.Mgmt.String(), Evaluated: true, Evidence: before.Evidence}, Vendor: vendor, Expected: doc.Expected(), Digest: doc.Digest()}
			root := t.TempDir()
			env := filestore.JournalEnvironment{Layout: nboot.Env{App: "firemon", Home: t.TempDir()}, Name: "lab"}
			selected, err := env.Bind(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			journal, err := selected.OpenExecutions()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = journal.Close() })
			store, err := bootstrap.OpenSnapshots(filepath.Join(root, "observations"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = store.Save(ctx, filestore.Snapshot{Device: "edge", Host: target.Mgmt.String(), Vendor: vendor,
				Config: after.Config(), CollectedAt: at.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			o := options{deps: &Deps{Now: func() time.Time { return at.Add(2 * time.Minute) }}}
			order := workOrder{Created: at, Members: []orderMember{member}}
			row := orderRow{Hops: []orderHop{{member.Cluster, plan.ReviewedIntents()}}, DependencyLines: []int{1}}
			// v0.14.0 receipts can prove every phase without clock timestamps.
			r := deploy.Receipt{ReviewDigest: doc.Digest(), Settled: true, Writes: deploy.Confirmed, Readback: deploy.Confirmed, Snapshot: deploy.Skipped,
				Record: apply.Record{Mode: apply.ModeExecute, Status: apply.StatusVerified, Observed: doc.Expected()}}
			cmds := doc.Script().Commands
			r.NativeCommit = vendor == firemon.VendorPaloAlto
			if r.NativeCommit {
				cmds = cmds[len(cmds)-1:]
			}
			for _, cmd := range cmds {
				r.Record.Commands = append(r.Record.Commands, cmd.Display())
			}
			r.Record.Acked = len(cmds)
			for _, phase := range []deploy.Phase{deploy.Unconfirmed, deploy.Confirmed} {
				r.Persistence = phase
				saved, _, _ := deploy.PreviousReview(ctx, reviewedReceipt{r}, doc)
				if err := journal.SaveReceipt(ctx, saved); err != nil {
					t.Fatal(err)
				}
				result, err := o.checkOrder(ctx, order, filepath.Dir(path), root)
				if err != nil || len(result.Members) != 1 {
					t.Fatalf("read journal: %+v, %v", result, err)
				}
				m := result.Members[0]
				check := row.verify(ctx, map[string]*memberCheck{"edge": &m}, at, map[int]bool{1: true})
				if m.Receipt == nil || m.Receipt.Persistence != phase || len(check.Checks) != 1 || !check.Checks[0].Verified ||
					check.Verified != (phase == deploy.Confirmed) {
					t.Fatalf("persistence %s: issues=%v ticket=%+v", phase, m.Issues, check)
				}
				blocked := row.verify(ctx, map[string]*memberCheck{"edge": &m}, at, nil)
				if blocked.Verified || !slices.Equal(blocked.PendingLines, []int{1}) {
					t.Fatalf("unresolved dependency: %+v", blocked)
				}
			}
		})
	}
}
