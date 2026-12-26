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

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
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
	for _, receipt := range []deploy.Receipt{
		{ObservedAt: at.Add(time.Second)},
		{Record: apply.Record{Finished: at.Add(time.Second)}},
	} {
		probe := memberCheck{orderMember: member, Receipt: &receipt}
		probe.checkObservation(s, nil, at.Add(-time.Minute), at.Add(time.Minute))
		if len(probe.Issues) == 0 || probe.observation.Firewall != nil {
			t.Fatal("accepted an observation predating the physical receipt")
		}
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
	m := memberCheck{orderMember: orderMember{Source: planfile.Source{Environment: "lab", Member: "edge"}, Device: inventory.Device{Host: "192.0.2.1"}, File: "plan.json", Vendor: firemon.VendorHillstone, Expected: fingerprint},
		Receipt: &deploy.Receipt{Environment: "lab", ObservedAt: r.ObservedAt, Readback: deploy.Confirmed, Archive: deploy.Failed, Writes: deploy.Confirmed, Persistence: deploy.Confirmed, ReviewDigest: digest}}
	snap := filestore.Snapshot{Environment: "lab", Member: "edge", Host: m.Device.Host, Vendor: m.Vendor, CollectedAt: r.ObservedAt, Fingerprint: string(fingerprint), WriteReview: string(digest), Persistence: string(deploy.Unconfirmed)}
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
			deny := firemon.SecurityRuleSpec{ID: "isolation", Name: "restricted client", Action: firemon.ActionDeny, Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("203.0.113.2")))}}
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

func TestOrderRecognizesExactPublishedSessionReadback(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	review, expected := evidence.DigestString("review"), evidence.DigestString("running")
	base := filestore.Snapshot{Device: "edge", Host: "192.0.2.1", Vendor: firemon.VendorHillstone, CollectedAt: at, Fingerprint: string(expected), WriteReview: string(review), Persistence: string(deploy.Confirmed)}
	receipt := deploy.Receipt{Settled: true, SnapshotName: base.Device, Snapshot: deploy.Confirmed, ObservedAt: at, ReviewDigest: review, Writes: deploy.Confirmed, Readback: deploy.Confirmed, Persistence: deploy.Confirmed,
		Record: apply.Record{Started: at.Add(-time.Second), Finished: at.Add(time.Second), Observed: expected, Status: apply.StatusVerified}}
	for _, tc := range []struct {
		name   string
		change func(*filestore.Snapshot, *deploy.Receipt)
		want   bool
	}{
		{"published snapshot", func(*filestore.Snapshot, *deploy.Receipt) {}, true},
		{"published environment", func(s *filestore.Snapshot, r *deploy.Receipt) {
			s.Environment, s.Member, s.Device = "lab", "fw", "lab/fw"
			r.Environment, r.Archive = "lab", deploy.Confirmed
		}, true},
		{"different destination", func(s *filestore.Snapshot, _ *deploy.Receipt) { s.Device = "other" }, false},
		{"unrelated observation during save", func(s *filestore.Snapshot, _ *deploy.Receipt) { s.CollectedAt = at.Add(time.Millisecond) }, false},
		{"no write binding", func(s *filestore.Snapshot, _ *deploy.Receipt) { s.WriteReview = "" }, false},
		{"wrong write", func(s *filestore.Snapshot, _ *deploy.Receipt) { s.WriteReview = string(evidence.DigestString("other")) }, false},
		{"pending publication", func(_ *filestore.Snapshot, r *deploy.Receipt) { r.Snapshot = deploy.Pending }, false},
		{"pending save", func(_ *filestore.Snapshot, r *deploy.Receipt) { r.Persistence = deploy.Unconfirmed }, false},
		{"unconfirmed close", func(_ *filestore.Snapshot, r *deploy.Receipt) { r.ReportUnconfirmed = true }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, r := base, receipt
			tc.change(&s, &r)
			m := memberCheck{orderMember: orderMember{Vendor: s.Vendor, Device: inventory.Device{Host: s.Host}, Digest: review, Expected: expected, Source: planfile.Source{Environment: s.Environment, Member: s.Member}}, Receipt: &r}
			m.checkObservation(s, nil, at.Add(-time.Minute), at.Add(time.Minute))
			if (len(m.Issues) == 0) != tc.want {
				t.Fatalf("issues %v, want accepted %t", m.Issues, tc.want)
			}
		})
	}
}
