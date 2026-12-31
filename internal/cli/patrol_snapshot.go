package cli

import (
	"context"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Physical and non-firewall sets share storage. Filter the immutable manifest
// before reading a single configuration. Member clocks, never directory mtimes,
// select the latest observation. Import receipts are a separate fallback.
func patrolSnapshot(ctx context.Context, q patrol.Query, id string) (*configuration.SnapshotSet, error) {
	dir := q.Profile.Storage().Snapshots
	if id == "" {
		var err error
		id, err = latestPatrolSnapshot(ctx, dir, q.Environment)
		if err != nil {
			return nil, err
		}
	} else {
		if !evidence.Digest(id).Valid() {
			return nil, fs.ErrNotExist
		}
		set, err := snapshot.OpenSetAt(ctx, dir, id)
		if err != nil {
			return nil, err
		}
		if !firewallSnapshot(set, q.Environment) || set.Manifest.Kind != "configuration" {
			return nil, fs.ErrNotExist
		}
	}
	archive := configuration.NewArchive(*q.Profile)
	return archive.OpenSnapshotSet(ctx, id)
}

func latestPatrolSnapshot(ctx context.Context, dir, environment string) (string, error) {
	var id string
	ids, err := snapshot.SetIDsAt(dir)
	if err != nil {
		return "", err
	}
	var newest, imported time.Time
	var importID string
	for _, candidate := range ids {
		set, err := snapshot.OpenSetAt(ctx, dir, candidate)
		if err != nil {
			return "", err
		}
		if !firewallSnapshot(set, environment) || set.Manifest.Kind != "configuration" {
			continue
		}
		for _, m := range set.Manifest.Members {
			if m.TimeBasis == "observation" && m.ObservedAt.After(newest) {
				newest, id = m.ObservedAt, candidate
			}
		}
		if id == "" {
			at := importReceiptTime(ctx, set)
			if at.After(imported) {
				imported, importID = at, candidate
			}
		}
	}
	if id == "" {
		id = importID
	}
	if id == "" {
		return "", fs.ErrNotExist
	}
	return id, ctx.Err()
}

func importReceiptTime(ctx context.Context, set *snapshot.Set) time.Time {
	st, err := store.OpenExisting(filepath.Dir(set.ConfigDir()))
	var receipt struct {
		ID string    `json:"snapshot"`
		At time.Time `json:"imported_at"`
	}
	if err != nil || st.ReadJSON(ctx, "import.json", 4096, &receipt) != nil || receipt.ID != set.ID {
		return time.Time{}
	}
	return receipt.At
}

// An import is suitable for inspecting the saved policy, never for asserting
// when a live device was observed. Require the oldest member to be fresh.
func patrolCoverage(s *configuration.SnapshotSet, now time.Time, ttl time.Duration) (time.Time, string) {
	if s.Origin == "import" {
		return time.Time{}, "import_time_only"
	}
	if s.Origin != "collect" || len(s.Members) == 0 {
		return time.Time{}, "observation_unverified"
	}
	var oldest time.Time
	for _, m := range s.Members {
		at := m.Evidence.CollectedAt
		if at.IsZero() || at.After(now) {
			return time.Time{}, "observation_unverified"
		}
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
	}
	if now.Sub(oldest) > ttl {
		return oldest, "configuration_stale"
	}
	return oldest, ""
}

func completePatrolSet(s *configuration.SnapshotSet) bool {
	return len(s.Gaps) == 0 && len(s.Inventory.CoverageGaps()) == 0 && len(s.Skipped) == 0 && len(s.Members) > 0
}

// A policy change and a changed interpretation are not interchangeable. Require
// advancing clocks on every member and an identical evaluated HA primary.
func samePatrolScope(a, b *configuration.SnapshotSet) bool {
	if a == nil || !completePatrolSet(a) || !completePatrolSet(b) || a.Origin != "collect" || b.Origin != "collect" || a.ModelVersion != b.ModelVersion || len(a.Members) != len(b.Members) || !reflect.DeepEqual(a.Topology, b.Topology) {
		return false
	}
	names := a.Inventory.Roster().Clusters()
	if !slices.Equal(names, b.Inventory.Roster().Clusters()) {
		return false
	}
	for _, name := range names {
		if a.Inventory.Primary(name) != b.Inventory.Primary(name) {
			return false
		}
	}
	for _, m := range a.Members {
		n, ok := b.MemberByHost(m.Device.Mgmt)
		if !ok || m.Config == nil || n.Config == nil || m.Device.ID != n.Device.ID || m.Device.Platform != n.Device.Platform || m.Device.Vendor != n.Device.Vendor || m.TopologyDeclared != n.TopologyDeclared || m.Config.TimeZone != n.Config.TimeZone || m.Config.TimeZoneFallback != n.Config.TimeZoneFallback || !reflect.DeepEqual(m.Platform.ServiceOverrides, n.Platform.ServiceOverrides) || m.Evidence.CollectedAt.IsZero() || !n.Evidence.CollectedAt.After(m.Evidence.CollectedAt) {
			return false
		}
	}
	return true
}

// The regular receipt authenticates a collection ID. The physical snapshot
// is a second artifact, and must describe the same run before comparison.
func matchesPatrolRound(s *configuration.SnapshotSet, r patrol.Round) bool {
	if s.Origin != "collect" || s.ID != r.Snapshot || s.Environment != r.Environment || len(s.Members) != r.Members || r.Members == 0 || r.At.IsZero() || r.Finished.Before(r.At) {
		return false
	}
	// A backup has exactly one configuration dimension per physical member.
	// Mirror patrol.Round.Confirm's sorted coverage encoding so a different
	// fleet cannot substitute a snapshot of equal size in the same time slot.
	keys := make([]string, 0, len(s.Members))
	for _, m := range s.Members {
		at := m.Evidence.CollectedAt
		if at.Before(r.At) || at.After(r.Finished) {
			return false
		}
		keys = append(keys, store.DeviceKey(m.Device, m.Device.Labels["view"]))
	}
	slices.Sort(keys)
	var coverage strings.Builder
	for _, k := range keys {
		coverage.WriteString(k)
		coverage.WriteString("\x00configuration\n")
	}
	return string(evidence.DigestString(coverage.String())) == r.Coverage
}

func priorPatrolSnapshot(ctx context.Context, q patrol.Query, current *configuration.SnapshotSet, fresh bool, out *patrol.Report) *configuration.SnapshotSet {
	if q.Before == "" {
		return nil
	}
	prior, err := patrolSnapshot(ctx, q, q.Before)
	if err != nil || prior == nil {
		out.Gaps = append(out.Gaps, "prior_snapshot_unavailable")
		return nil
	}
	if q.Scheduled && !matchesPatrolRound(prior, q.BeforeRound) {
		out.Gaps = append(out.Gaps, "invalid_receipt")
		return nil
	}
	out.Before = prior.ID
	if !fresh || !samePatrolScope(prior, current) {
		out.Gaps = append(out.Gaps, "firewall_scope_or_clock_changed")
		return nil
	}
	out.Comparable = true
	return prior
}
