package configuration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestFixedSetPinsInterpretationAndMissingMembers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := t.TempDir()
	d := device.Device{ID: "edge", Name: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	peer := device.Device{ID: "peer", Name: "peer", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.2")}
	p := filepath.Join(source, "edge-192.0.2.1.txt")
	if err := os.WriteFile(p, []byte("hostname edge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2025, 3, 1, 3, 0, 0, 0, time.UTC)
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab", Now: func() time.Time { return at }}
	req := configuration.ImportRequest{Directory: source, Scope: configuration.Scope{Targets: []configuration.Target{
		{Device: d, TimeZone: "Asia/Shanghai", Topology: yamlfile.Firewall{Name: "East", Cluster: "HA", Role: "active"}},
		{Device: peer, Topology: yamlfile.Firewall{Name: "West", Cluster: "HA", Role: "backup"}},
	}}}
	first, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Gaps) != 1 || first.Gaps[0].Member != "peer" || first.Inventory.Primary("HA") != "East" || len(first.Inventory.CoverageGaps()) != 0 {
		t.Fatalf("scope/gaps %v %v", first.Inventory.Clusters(), first.Gaps)
	}
	m := first.Members[0]
	if m.Config == nil || m.Firewall == nil || m.Config.TimeZone != "Asia/Shanghai" || !m.Evidence.CollectedAt.IsZero() || !m.Evidence.ImportedAt.Equal(at) || !m.Digest.Valid() {
		t.Fatalf("member provenance %+v", m.Evidence)
	}
	a.Now = func() time.Time { return at.Add(time.Hour) }
	repeated, err := a.Import(ctx, req)
	if err != nil || repeated.ID != first.ID || !repeated.Members[0].Evidence.ImportedAt.Equal(at) {
		t.Fatalf("repeat %v %v", repeated, err)
	}
	req.Scope.Targets[0].Topology.Cluster = "new"
	req.Scope.Targets[1].Topology.Cluster = "new"
	revised, err := a.Import(ctx, req)
	if err != nil || revised.ID == first.ID {
		t.Fatalf("changed topology %v", err)
	}
	req.Scope.Targets[0].Topology.Role, req.Scope.Targets[1].Topology.Role = "backup", "active"
	missingActive, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if gaps := missingActive.Inventory.CoverageGaps(); len(gaps) != 1 || gaps[0].Member != "peer" || len(missingActive.Inventory.Clusters()) != 0 {
		t.Fatalf("standby promoted without primary evidence: clusters %v, gaps %v", missingActive.Inventory.Clusters(), gaps)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	historical, err := a.OpenSnapshotSet(ctx, first.ID)
	if err != nil || historical.Inventory.Primary("HA") != "East" || len(historical.Inventory.CoverageGaps()) != 0 || historical.Members[0].Config.Hostname != "edge" {
		t.Fatalf("historical replay %v", err)
	}
	raw, err := snapshot.OpenSet(ctx, a.CacheDir, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raw.ConfigDir(), "edge-192.0.2.1.txt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.OpenSnapshotSet(ctx, first.ID); !errors.Is(err, snapshot.ErrCorrupt) {
		t.Fatalf("damaged bytes accepted: %v", err)
	}
}

func observed(target device.Device, at time.Time) configuration.Observation {
	raw := "hostname " + target.ID + "\n"
	obs := archive.Observation{
		Text: raw, Digest: evidence.DigestString(raw), RecordedAt: at,
		Receipt: &cache.Receipt{Device: target, Source: cache.SourceCollected,
			Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Source: cache.SourceCollected, ObservedAt: at, Status: evidence.StatusComplete}}},
	}
	return configuration.Observation{TimeBasis: "observation", Observation: obs}
}

type readFunc func(context.Context, device.Device, cache.Mode) (configuration.Observation, error)

func (f readFunc) Read(ctx context.Context, d device.Device, mode cache.Mode) (configuration.Observation, error) {
	return f(ctx, d, mode)
}

func TestCollectedSnapshotKeepsObservedActiveMember(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.November, 26, 3, 0, 0, 0, time.UTC)
	reader := readFunc(func(_ context.Context, target device.Device, _ cache.Mode) (configuration.Observation, error) {
		obs := observed(target, at)
		obs.HA = inventory.HAObservation{Role: firemon.HARoleStandby, ObservedAt: at.Add(time.Second)}
		if target.ID == "west" {
			obs.HA.Role = firemon.HARoleActive
		}
		return obs, nil
	})
	targets := []configuration.Target{
		{Device: device.Device{ID: "east", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.10")},
			Topology: yamlfile.Firewall{Name: "east", Cluster: "pair", Role: "active"}},
		{Device: device.Device{ID: "west", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.11")},
			Topology: yamlfile.Firewall{Name: "west", Cluster: "pair", Role: "backup"}},
	}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab", Now: func() time.Time { return at.Add(2 * time.Second) }}
	s, err := configuration.Collect(t.Context(), a, configuration.CollectionRequest{Scope: configuration.Scope{Targets: targets}}, reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := a.OpenSnapshotSet(t.Context(), s.ID)
	if err != nil {
		t.Fatal(err)
	}
	devices := sealed.Inventory.Devices("pair")
	if len(devices) != 2 || devices[0].ID != "west" || !devices[0].Evaluated || devices[0].DeclaredRole != inventory.RoleBackup ||
		devices[0].Evidence.HA != (inventory.HAObservation{Role: firemon.HARoleActive, ObservedAt: at.Add(time.Second)}) || len(sealed.Inventory.CoverageGaps()) != 0 {
		t.Fatalf("sealed roles %+v, gaps %+v", devices, sealed.Inventory.CoverageGaps())
	}
}

func TestCollectUsesOnlyFreshObservations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	at := time.Date(2025, 3, 1, 5, 0, 0, 0, time.UTC)
	d := device.Device{ID: "fw", Name: "fw", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: "hillstone"}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "test"}
	req := configuration.CollectionRequest{Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	reader := readFunc(func(_ context.Context, target device.Device, mode cache.Mode) (configuration.Observation, error) {
		if mode != cache.ModeLive || target.ID != "fw" {
			t.Fatalf("collection request %v %v", mode, target)
		}
		return observed(target, at), nil
	})
	s, err := configuration.Collect(ctx, a, req, reader)
	if err != nil || len(s.Members) != 1 || len(s.Gaps) != 0 || !s.Members[0].Evidence.CollectedAt.Equal(at) || !s.Members[0].Evidence.ImportedAt.IsZero() {
		t.Fatalf("collection %v %v", s, err)
	}
	fallback := readFunc(func(context.Context, device.Device, cache.Mode) (configuration.Observation, error) {
		obs := observed(d, at)
		obs.Cached = true
		return obs, nil
	})
	partial, err := configuration.Collect(ctx, a, req, fallback)
	if err != nil || len(partial.Gaps) != 1 || partial.Members[0].Config != nil {
		t.Fatalf("fallback promoted %v %v", partial, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := configuration.Collect(cancelled, a, req, reader); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
}

func TestLegacySetRetainsUsableEvidenceAndUnknownHistoricalScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := device.Device{ID: "old", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.18"), Platform: "hillstone"}
	devices, _ := device.New([]device.Device{d})
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "edge-192.0.2.18.txt"), []byte("hostname edge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab"}
	_, raw, err := snapshot.ImportSet(ctx, a.CacheDir, a.Environment, devices, src, false)
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := a.OpenSnapshotSet(ctx, raw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed.Gaps) != 1 || fixed.Gaps[0].Reason != "historical_context_unavailable" || len(fixed.Members) != 1 || fixed.Members[0].Config.Hostname != "edge" || !fixed.ImportedAt.IsZero() {
		t.Fatalf("legacy evidence %v gaps %v", fixed.Origin, fixed.Gaps)
	}
}

func TestOlderModelIsRebuiltFromTheArchivedInputs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := t.TempDir()
	body := "hostname edge\n"
	if err := os.WriteFile(filepath.Join(source, "edge-192.0.2.1.txt"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	book, err := firemon.ParseServiceBook([]byte(`{"TICKET":["tcp/13579"]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab"}
	d := device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	current, err := a.Import(ctx, configuration.ImportRequest{Directory: source, Scope: configuration.Scope{
		Targets: []configuration.Target{{Device: d, TimeZone: "Asia/Shanghai", Services: book}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := snapshot.OpenSet(ctx, a.CacheDir, current.ID)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(raw.ConfigDir())
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	version := func(n int) []byte { return fmt.Appendf(nil, `"model_version":%d`, n) }
	manifest = bytes.Replace(manifest, version(firemon.ModelVersion), version(firemon.ModelVersion-1), 1)
	id := string(evidence.DigestOf(manifest))
	oldDir := filepath.Join(filepath.Dir(dir), id)
	if err = os.CopyFS(oldDir, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(oldDir, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(oldDir, "import.json")
	receipt, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, bytes.ReplaceAll(receipt, []byte(current.ID), []byte(id)), 0600); err != nil {
		t.Fatal(err)
	}
	fixed, err := a.OpenSnapshotSet(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	m := fixed.Members[0]
	if m.Config == nil || m.Config.Hostname != "edge" || m.Config.TimeZone != "Asia/Shanghai" || m.Raw != body ||
		m.Platform.Services["TICKET"][0].String() != "tcp/13579" || fixed.ModelVersion != firemon.ModelVersion-1 || m.Evidence.SnapshotID != id {
		t.Fatalf("archived parser inputs or identity lost: %v", m.Evidence)
	}
	if gaps := fixed.Inventory.CoverageGaps(); len(gaps) != 1 || gaps[0].Reason != "historical_model_version_unavailable" {
		t.Fatalf("missing model version evidence: %v", gaps)
	}
}

func TestDryRunAndConcurrentImportPublishOneGeneration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := t.TempDir()
	path := filepath.Join(src, "edge-192.0.2.8.txt")
	if err := os.WriteFile(path, []byte("StoneOS 5.5\nhostname edge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{CacheDir: filepath.Join(t.TempDir(), "cache"), Environment: "lab"}
	req := configuration.ImportRequest{Directory: src, DryRun: true}
	preview, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := snapshot.SetIDs(a.CacheDir)
	if err != nil || len(ids) != 0 {
		t.Fatalf("preview published %v %v", ids, err)
	}
	req.DryRun = false
	results := make(chan *configuration.SnapshotSet, 4)
	failures := make(chan error, 4)
	for range 4 {
		go func() { set, err := a.Import(ctx, req); results <- set; failures <- err }()
	}
	var first time.Time
	for range 4 {
		set, err := <-results, <-failures
		if err != nil || set == nil {
			t.Fatalf("concurrent import %v", err)
		}
		if first.IsZero() {
			first = set.ImportedAt
		}
		if set.ID != preview.ID || !set.ImportedAt.Equal(first) {
			t.Fatalf("immutable generation %s %v", set.ID, set.ImportedAt)
		}
	}
	ids, err = snapshot.SetIDs(a.CacheDir)
	if err != nil || len(ids) != 1 || ids[0] != preview.ID {
		t.Fatalf("published %v %v", ids, err)
	}
}

func TestParserInputsAndRawDigestRemainBoundAcrossReload(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := t.TempDir()
	body := "set deviceconfig system hostname fw\nset deviceconfig system timezone America/New_York\n"
	if err := os.WriteFile(filepath.Join(source, "fw-192.0.2.11.txt"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab"}
	book, err := firemon.ParseServiceBook([]byte(`{"TICKET":["tcp/13579"]}`))
	if err != nil {
		t.Fatal(err)
	}
	req := configuration.ImportRequest{Directory: source, Scope: configuration.Scope{Targets: []configuration.Target{{Device: device.Device{ID: "fw", Name: "fw", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.11")}, Services: book}}}}
	first, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	secondBook, err := firemon.ParseServiceBook([]byte(`{"TICKET":["udp/13579"]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Scope.Targets[0].Services = secondBook
	second, err := a.Import(ctx, req)
	if err != nil || first.ID == second.ID {
		t.Fatalf("mutable inputs failed to separate IDs %v", err)
	}
	fixed, err := a.OpenSnapshotSet(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := fixed.Members[0]
	if m.Config.TimeZone != "America/New_York" || m.Platform.Services["TICKET"][0].String() != "tcp/13579" || m.Raw != body {
		t.Fatalf("parser inputs %s %v", m.Config.TimeZone, m.Platform.Services["TICKET"])
	}
}

func TestMultiViewRawAndCatalogModelsSurviveWithoutPolicyBaseline(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := t.TempDir()
	body := "set vsys east address host ip-netmask 192.0.2.1/32\nset vsys west address host ip-netmask 198.51.100.1/32\n"
	d := device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: "palo_alto"}
	p := filepath.Join(src, "edge-192.0.2.10.txt")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{CacheDir: t.TempDir(), Environment: "lab"}
	req := configuration.ImportRequest{Directory: src, Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	set, err := a.Import(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	replayed, err := a.OpenSnapshotSet(ctx, set.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*configuration.SnapshotSet{set, replayed} {
		m := s.Members[0]
		if m.Config != nil || m.Firewall != nil || m.Raw != body || len(m.Views) != 2 || len(s.Inventory.Clusters()) != 0 || len(s.Gaps) != 1 || s.Gaps[0].Reason != "multiple_virtual_systems" {
			t.Fatalf("invalid multi-view evidence: %v %v", m.Device, m.Views)
		}
		got := map[string]string{}
		for _, v := range m.Views {
			for _, obj := range v.Addresses {
				if obj.Name == "host" {
					got[v.VirtualSystem] = obj.Entries[0].Prefix.String()
				}
			}
		}
		if got["east"] != "192.0.2.1/32" || got["west"] != "198.51.100.1/32" {
			t.Fatalf("mixed object views: %v", got)
		}
	}
}
