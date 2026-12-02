package cli

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestOrderRechecksMemberObservationsAndDependencies(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	platform, err := bootstrap.Lookup(firemon.VendorHillstone, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := platform.ParseContext(ctx, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	store, err := bootstrap.OpenSnapshots(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Save(ctx, filestore.Snapshot{Device: "edge", Vendor: platform.Vendor, Host: "192.0.2.1", Config: cfg, Raw: string(raw), CollectedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	member := orderMember{Cluster: "edge", Device: inventory.Device{Host: s.Host, Evidence: inventory.Evidence{Snapshot: s.Device}}, Vendor: s.Vendor, Expected: evidence.Digest(s.Fingerprint)}
	var in design.Intent
	if err := json.Unmarshal([]byte(`{"src":"198.51.100.9","dst":"172.16.0.10","service":"tcp/443"}`), &in); err != nil {
		t.Fatal(err)
	}
	row := orderRow{Hops: []orderHop{{"edge", []design.Intent{in}}}, DependencyLines: []int{2}}
	m := memberCheck{orderMember: member}
	m.checkSnapshot(ctx, store, []filestore.Snapshot{s}, at.Add(-time.Minute), at)
	if len(m.Issues) > 0 {
		t.Fatal(m.Issues)
	}
	m.Verified = true
	members := map[string]*memberCheck{"edge": &m}
	good := row.verify(ctx, members, at, map[int]bool{2: true})
	if !good.Verified || len(good.Checks) != 1 || !good.Checks[0].Verified {
		t.Fatalf("current observations: %+v", good)
	}
	if blocked := row.verify(ctx, members, at, map[int]bool{2: false}); blocked.Verified || !blocked.Checks[0].Verified {
		t.Fatalf("unconfirmed prerequisite: %+v", blocked)
	}
	m.Verified = false
	if partial := row.verify(ctx, members, at, map[int]bool{2: true}); partial.Verified || !partial.Checks[0].Verified {
		t.Fatalf("running ACL alone closed a partial execution: %+v", partial)
	}
	alias := s
	alias.Device, alias.Fingerprint = "new-observation", "changed"
	for _, tc := range []struct {
		name  string
		after time.Time
		host  string
		snaps []filestore.Snapshot
	}{
		{"old", at.Add(time.Second), s.Host, nil},
		{"wrong member", at, "192.0.2.2", nil},
		{"conflicting alias", at, s.Host, []filestore.Snapshot{alias}},
	} {
		probe := memberCheck{orderMember: member}
		probe.Device.Host = tc.host
		probe.checkSnapshot(ctx, store, tc.snaps, tc.after, at)
		if len(probe.Issues) == 0 || probe.observation.Firewall != nil {
			t.Errorf("%s accepted unusable member snapshot", tc.name)
		}
	}
}

func TestWorkOrderIntegrityAndReferences(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	hash := evidence.DigestOf([]byte("fingerprint"))
	order := workOrder{Model: firemon.ModelVersion, Created: time.Now().UTC(), Members: []orderMember{{Cluster: "edge", Vendor: firemon.VendorHillstone, Device: inventory.Device{Host: "192.0.2.1", Evidence: inventory.Evidence{Fingerprint: string(hash)}}, Expected: hash, File: "review.json", Digest: hash}}, Rows: []orderRow{{Ticket: ticket{Line: 1}, Hops: []orderHop{{Cluster: "edge"}}}}}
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

func TestOrderAcceptsFreshCollectionAfterLocalPublicationFailure(t *testing.T) {
	t.Parallel()
	r := deploy.Receipt{ObservedAt: time.Now().UTC()}
	for _, tc := range []struct {
		err     error
		pending bool
	}{
		{nil, false}, {deploy.ErrSnapshot, false},
		{errors.Join(deploy.ErrSnapshot, deploy.ErrUnconfirmedExecution), true},
		{errors.Join(deploy.ErrSnapshot, deploy.ErrArchive), false},
		{errors.Join(deploy.ErrArchive, deploy.ErrUnconfirmedExecution), true},
		{deploy.ErrReviewMismatch, true},
	} {
		if got := receiptIssue(r, tc.err); (got != "") != tc.pending {
			t.Errorf("receipt %v: %q", tc.err, got)
		}
	}
	// A later collection of the original expected bytes can repair a storage
	// failure only when the saved receipt belongs to that same physical write.
	digest := evidence.DigestOf([]byte("review"))
	fingerprint := evidence.DigestOf([]byte("configuration"))
	m := memberCheck{orderMember: orderMember{Device: inventory.Device{Host: "192.0.2.1"}, File: "plan.json", Vendor: firemon.VendorHillstone, Expected: fingerprint},
		Receipt: &deploy.Receipt{Environment: "lab", Archive: deploy.Failed, Writes: deploy.Confirmed, Persistence: deploy.Confirmed, ReviewDigest: digest}}
	snap := filestore.Snapshot{Host: m.Device.Host, Vendor: m.Vendor, CollectedAt: r.ObservedAt, Fingerprint: string(fingerprint), WriteReview: string(digest), Persistence: string(deploy.Unconfirmed)}
	m.checkObservation(snap, nil, r.ObservedAt, r.ObservedAt)
	if !m.ArchiveRecovered || len(m.Issues) != 0 {
		t.Fatalf("matching physical write: %v", m.Issues)
	}
	snap.WriteReview = string(evidence.DigestOf([]byte("different write")))
	m.checkObservation(snap, nil, r.ObservedAt, r.ObservedAt)
	if m.ArchiveRecovered || len(m.Issues) == 0 {
		t.Fatal("a later unresolved write inherited the earlier persistence")
	}

	candidate := deploy.Receipt{CandidateBatch: true}
	if got := receiptIssue(candidate, deploy.ErrUnconfirmedExecution); !strings.Contains(got, "作业的最终状态") {
		t.Fatalf("unconfirmed batch: %s", got)
	}
	candidate.Record.Failure = failure.CodeRejected
	if got := receiptIssue(candidate, deploy.ErrUnconfirmedExecution); !strings.Contains(got, "设备拒绝") {
		t.Fatalf("rejected batch: %s", got)
	}
	if receiptIssue(deploy.Receipt{}, deploy.ErrSnapshot) == "" {
		t.Error("missing readback time accepted")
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
			m := memberCheck{orderMember: orderMember{Vendor: vendor}, observation: filestore.Snapshot{Firewall: fw}}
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
			m.observation.Firewall, err = firemon.Compile(changed)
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
