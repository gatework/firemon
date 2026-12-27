package configuration_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func proofObservation(d device.Device, at time.Time) configuration.Observation {
	o := observed(d, at)
	o.Receipt.Identity = cache.IdentityMatched
	dim := &o.Receipt.Dimensions[0]
	dim.Identity = cache.IdentityMatched
	dim.Commands = []cache.CommandReceipt{{Command: "running-config", Identity: cache.IdentityMatched,
		CollectionID: "session-1", Digest: o.Digest, Source: cache.SourceCollected, ObservedAt: at}}
	return o
}

func TestObservationRejectsConflictingSessionProof(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	at := time.Unix(1700000000, 0).UTC()
	for _, tc := range []struct {
		name   string
		change func(*cache.Receipt)
	}{
		{"receipt", func(r *cache.Receipt) { r.Identity = cache.IdentityMismatch }},
		{"dimension", func(r *cache.Receipt) { r.Dimensions[0].Identity = cache.IdentityUnavailable }},
		{"command", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch }},
		{"no session", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].CollectionID = "" }},
		{"no command", func(r *cache.Receipt) { r.Dimensions[0].Commands = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := proofObservation(d, at)
			tc.change(o.Receipt)
			if err := o.Validate(d, at); err == nil {
				t.Error("accepted live configuration with inconsistent identity")
			}
			r := o.Receipt
			o.Cached, r.Stored = true, true
			r.Source, r.Dimensions[0].Source = cache.SourceStored, cache.SourceStored
			for i := range r.Dimensions[0].Commands {
				r.Dimensions[0].Commands[i].Source = cache.SourceStored
			}
			if err := o.ValidateCached(d, at); err == nil {
				t.Error("accepted cached configuration with inconsistent identity")
			}
		})
	}
}

func TestCollectionKeepsPhysicalProofAndRejectsAnotherSession(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Unix(1700000000, 0).UTC()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	o := proofObservation(d, at)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	row, err := o.Save(ctx, st, d, at)
	if err != nil {
		t.Fatal(err)
	}
	if row.SessionIdentity != cache.IdentityMatched || row.CollectionID != "session-1" {
		t.Error("backup dropped the original session")
	}
	if err := backup.Finish(ctx, st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	req := configuration.ImportRequest{Directory: st.Root(), Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	a := configuration.Archive{Environment: "lab", CacheDir: t.TempDir()}
	good, err := a.SealCollection(ctx, req, map[string]configuration.Observation{d.ID: o})
	if err != nil {
		t.Fatal(err)
	}
	if m := good.Members[0]; m.Source != cache.SourceCollected || m.Identity != "" || m.Firewall == nil {
		t.Errorf("original collection unavailable or pinned copy asserted live identity: %v", m.Member)
	}
	imported, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	for _, pinned := range []*configuration.SnapshotSet{good, imported} {
		opened, err := a.OpenSnapshotSet(ctx, pinned.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := a.UpdateCache(ctx, opened, true); err != nil || n != 1 || opened.Members[0].Source != cache.SourceCollected {
			t.Fatalf("valid %s not reusable: %d %v", pinned.Origin, n, err)
		}
	}
	if n, err := a.UpdateCache(ctx, imported, false); err != nil || n != 1 {
		t.Fatalf("valid import not stored: %d %v", n, err)
	}
	if n, err := a.UpdateCache(ctx, good, false); err != nil || n != 0 {
		t.Fatalf("exact retry changed the archive: %d %v", n, err)
	}
	o.Receipt.Dimensions[0].Commands[0].CollectionID = "session-2"
	set, err := a.SealCollection(ctx, req, map[string]configuration.Observation{d.ID: o})
	if err != nil {
		t.Fatal(err)
	}
	if m := set.Members[0]; m.Raw != "" || m.Reason != "unconfirmed_collection" {
		t.Error("accepted probes from a different physical session")
	}
}

func TestImportedProvenanceCannotRefreshCache(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		source   cache.Source
		identity cache.IdentityStatus
		gap      string
	}{
		{"reused", cache.SourceReused, "", ""},
		{"fallback", cache.SourceFallback, "", ""},
		{"unverified", cache.SourceCollected, cache.IdentityUnavailable, "identity_unavailable"},
		{"unknown source", "", "", "observation_source_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
			a, sets := importedEvidence(t, d, "hostname edge\n", tc.source, tc.identity)
			raw, err := snapshot.OpenSet(ctx, a.CacheDir, sets[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := backup.Open(ctx, raw.ConfigDir())
			if err != nil {
				t.Fatal(err)
			}
			if r := dir.Records()[0]; r.SessionIdentity != tc.identity || r.Source != tc.source {
				t.Errorf("backup copy lost provenance %s/%s", r.Source, r.SessionIdentity)
			}
			for _, s := range sets {
				m := s.Members[0]
				if tc.gap != "" && (len(s.Gaps) != 1 || s.Gaps[0].Reason != tc.gap) {
					t.Errorf("missing provenance gap %q: %v", tc.gap, s.Gaps)
				}
				if m.Raw == "" || m.Source != tc.source || m.Identity != tc.identity {
					t.Errorf("lost provenance %s/%s", m.Source, m.Identity)
				}
				for _, preview := range []bool{true, false} {
					if n, err := a.UpdateCache(ctx, s, preview); err != nil || n != 0 {
						t.Errorf("promoted historical evidence %d, %v", n, err)
					}
				}
				s.Members[0].Source, s.Members[0].Identity = cache.SourceCollected, ""
				if _, err := a.UpdateCache(ctx, s, false); !errors.Is(err, snapshot.ErrCorrupt) {
					t.Errorf("edited provenance: %v", err)
				}
			}
			if _, err := os.Stat(filepath.Join(a.CacheDir, "configurations")); !errors.Is(err, os.ErrNotExist) {
				t.Error("created live cache")
			}
		})
	}
}

func TestImportRejectsContradictoryBackupReceipt(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	for _, tc := range []struct {
		source   cache.Source
		identity cache.IdentityStatus
		reason   string
	}{
		{cache.SourceUnavailable, "", "invalid_receipt"},
		{cache.SourceCollected, cache.IdentityMismatch, "identity_mismatch"},
	} {
		_, sets := importedEvidence(t, d, "hostname edge\n", tc.source, tc.identity)
		for _, s := range sets {
			if m := s.Members[0]; m.Raw != "" || m.Reason != tc.reason || m.Identity != tc.identity {
				t.Errorf("contradictory backup accepted: %+v", m.Member)
			}
		}
	}
}

func TestManagedArchiveRejectsMixedProfiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	env := bootstrap.Env{App: "firemon", Environ: map[string]string{"GATEWORK_HOME": root}}
	profile, err := env.StorageProfile("lab")
	if err != nil {
		t.Fatal(err)
	}
	other, err := env.StorageProfile("other")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, profile := range []bootstrap.Environment{
		{Name: "other", Paths: profile.Paths, CacheDir: profile.CacheDir},
		{Name: "lab", Paths: profile.Paths, CacheDir: other.CacheDir},
	} {
		a := configuration.NewArchive(profile)
		if _, err := a.UpdateCache(ctx, &configuration.SnapshotSet{Environment: profile.Name}, false); err == nil {
			t.Error("accepted inconsistent environment and storage")
		}
	}
}

func TestInterruptedCollectionRecordsAttemptWithoutPublishing(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := configuration.Archive{Environment: "lab", CacheDir: t.TempDir()}
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	req := configuration.CollectionRequest{BackupRoot: t.TempDir(), Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	reader := readFunc(func(work context.Context, _ device.Device, _ cache.Mode) (configuration.Observation, error) {
		cancel()
		return configuration.Observation{}, work.Err()
	})
	set, err := configuration.Collect(ctx, a, req, reader)
	if !errors.Is(err, context.Canceled) || set != nil {
		t.Fatalf("interrupted attempt: %v %v", set, err)
	}
	dir, err := backup.LatestAttempt(t.Context(), req.BackupRoot)
	if err != nil || dir == "" {
		t.Fatalf("missing final attempt: %v", err)
	}
	opened, err := backup.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if rows := opened.Records(); len(rows) != 1 || rows[0].Status != backup.StatusMissing || rows[0].Host != d.Mgmt {
		t.Errorf("lost failure for physical target: %+v", rows)
	}
	if ids, err := snapshot.SetIDs(a.CacheDir); err != nil || len(ids) != 0 {
		t.Errorf("published on cancellation: %v %v", ids, err)
	}
}

func TestManagedArchiveRechecksExistingPath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	env := bootstrap.Env{App: "firemon", Environ: map[string]string{"GATEWORK_HOME": root}}
	profile, err := env.StorageProfile("lab")
	if err != nil {
		t.Fatal(err)
	}
	a := configuration.NewArchive(profile)
	if _, err := a.UpdateCache(t.Context(), &configuration.SnapshotSet{Environment: profile.Name}, false); err != nil {
		t.Fatalf("valid storage profile: %v", err)
	}
	if err := os.MkdirAll(profile.Paths.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(profile.Paths.Dir, "data")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UpdateCache(t.Context(), &configuration.SnapshotSet{Environment: profile.Name}, false); !errors.Is(err, bootstrap.ErrConfig) {
		t.Errorf("invalid managed path: %v", err)
	}
}

func TestVendorConflictPreservesArchiveWithoutReplacingCache(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	const text = "set deviceconfig system timezone Asia/Tokyo\n"
	a, sets := importedEvidence(t, d, text, cache.SourceCollected, "")
	for _, s := range sets {
		if len(s.Gaps) != 1 || s.Gaps[0].Reason != "vendor_mismatch" || s.Members[0].Raw != text {
			t.Fatalf("lost original evidence: %v", s.Gaps)
		}
		if n, err := a.UpdateCache(ctx, s, true); err != nil || n != 0 {
			t.Errorf("foreign configuration entered live cache: %d %v", n, err)
		}
	}
}

func importedEvidence(t *testing.T, d device.Device, text string, source cache.Source, identity cache.IdentityStatus) (configuration.Archive, []*configuration.SnapshotSet) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, st, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	row, err := backup.Save(ctx, st, d, []byte(text), time.Unix(1700000000, 0), source)
	if err != nil {
		t.Fatal(err)
	}
	row.SessionIdentity = identity
	if err := backup.Finish(ctx, st, []backup.FileReceipt{row}); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{Environment: "lab", CacheDir: t.TempDir()}
	req := configuration.ImportRequest{Directory: st.Root(), Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	set, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := a.OpenSnapshotSet(ctx, set.ID)
	if err != nil {
		t.Fatal(err)
	}
	return a, []*configuration.SnapshotSet{set, opened}
}
