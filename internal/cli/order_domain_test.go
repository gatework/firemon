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

	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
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

// A backend ACL alone cannot close a published-port ticket.
func TestOrderRechecksPublishedPortOnBothVendors(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	for _, vendor := range []firemon.Vendor{firemon.VendorHillstone, firemon.VendorPaloAlto} {
		t.Run(vendor.String(), func(t *testing.T) {
			t.Parallel()
			p, err := bootstrap.Lookup(vendor, time.UTC, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join("../../vendors", vendor.String(), "testdata/basic.conf"))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := p.ParseContext(t.Context(), string(raw))
			if err != nil {
				t.Fatal(err)
			}
			fw, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			m := memberCheck{orderMember: orderMember{Vendor: vendor}, firewall: fw, platform: p}
			var in design.Intent
			if err := json.Unmarshal([]byte(`{"src":"203.0.113.1","dst":"172.16.0.10","service":"tcp/8080","nat":{"mode":"destination","address":"198.51.100.80","port":80}}`), &in); err != nil {
				t.Fatal(err)
			}
			if c := m.checkAccess(t.Context(), in, at); !c.Verified || len(c.Paths) == 0 || c.Paths[0].AfterDNAT == nil || len(c.Paths[0].Decisions) == 0 || c.Paths[0].Decisions[0].Name != "web-in" {
				t.Fatalf("publication evidence: %+v", c)
			}
			published := m.checkAccess(t.Context(), in, at)
			path := published.Paths[0]
			wantPolicy := "172.16.0.10"
			if vendor == firemon.VendorPaloAlto {
				wantPolicy = "198.51.100.80"
			}
			if path.Policy == nil || path.Policy.Dst.String() != wantPolicy || path.AfterDNAT.Dst.String() != "172.16.0.10" || path.AfterDNAT.Service.String() != "tcp/8080" || published.NATVerified == nil || !*published.NATVerified {
				t.Fatalf("packet evidence: %+v", path)
			}
			// The original mapping survives drift, while one client now hits a
			// higher-priority isolation rule. Both actual decisions must be visible.
			changed := fw.Config()
			deny := firemon.SecurityRule{ID: "isolation", Name: "restricted client", Action: firemon.ActionDeny, Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("203.0.113.2")))}}
			changed.Rules = slices.Insert(changed.Rules, 0, deny)
			m.firewall, err = firemon.Compile(changed)
			if err != nil {
				t.Fatal(err)
			}
			both := in
			both.Src, err = traffic.ParseAddressSet("203.0.113.1,203.0.113.2")
			if err != nil {
				t.Fatal(err)
			}
			c := m.checkAccess(t.Context(), both, at)
			decisions := map[string]query.Outcome{}
			for _, path := range c.Paths {
				for _, d := range path.Decisions {
					decisions[d.Name] = d.Outcome
				}
			}
			if c.Verified || c.Verdict != query.VerdictPartial || c.NATVerified == nil || !*c.NATVerified || decisions["restricted client"] != query.OutcomeDeny || decisions["web-in"] != query.OutcomePermit {
				t.Fatalf("partial observed review: %+v", c)
			}
			in.NAT.Port = 81
			if c := m.checkAccess(t.Context(), in, at); c.Verified || c.NATIssue == "" {
				t.Fatalf("unpublished port: %+v", c)
			}
		})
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
			member := orderMember{Cluster: "edge", Device: inventory.Device{Host: target.Mgmt.String(), Evidence: before.Evidence}, Vendor: vendor, Expected: doc.Expected(), Digest: doc.Digest()}
			observation := workflow.Loaded{Firewall: after, Evidence: inventory.Evidence{CollectedAt: at.Add(time.Minute)}}
			row := orderRow{Hops: []orderHop{{member.Cluster, plan.ReviewedIntents()}}, DependencyLines: []int{1}}
			r := deploy.Receipt{ReviewDigest: doc.Digest(), Settled: true, Writes: deploy.Confirmed, Readback: deploy.Confirmed, Snapshot: deploy.Failed,
				Record: apply.Record{Mode: apply.ModeExecute, Status: apply.StatusVerified, Finished: at, Observed: doc.Expected()}}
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
				m := memberCheck{orderMember: member}
				m.checkReceipt(ctx, path, reviewedReceipt{r})
				m.observe(observation, platform, at, at.Add(2*time.Minute))
				m.Verified = len(m.Issues) == 0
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
