package configuration_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestObservationRejectsUnconfirmedBytes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1"), Labels: map[string]string{"view": "red"}}
	for _, tc := range []struct {
		name   string
		change func(*configuration.Observation)
	}{
		{"missing view", func(o *configuration.Observation) { o.Receipt.Device.Labels = nil }},
		{"wrong view", func(o *configuration.Observation) { o.Receipt.Device.Labels["view"] = "blue" }},
		{"wrong member", func(o *configuration.Observation) { o.Receipt.Device.ID = "peer" }},
		{"wrong platform", func(o *configuration.Observation) { o.Receipt.Device.Platform = "palo_alto" }},
		{"future", func(o *configuration.Observation) {
			o.RecordedAt = now.Add(time.Second)
			o.Receipt.Dimensions[0].ObservedAt = o.RecordedAt
		}},
		{"file mtime", func(o *configuration.Observation) { o.TimeBasis = "file_mtime" }},
		{"no digest", func(o *configuration.Observation) { o.Digest = "" }},
		{"modified text", func(o *configuration.Observation) { o.Text += "more" }},
		{"stored", func(o *configuration.Observation) { o.Cached = true }},
		{"close failure", func(o *configuration.Observation) { o.Receipt.CloseFailure = failure.CodeClosed }},
		{"storage failure", func(o *configuration.Observation) { o.Receipt.StorageFailure = failure.CodeStorage }},
		{"refresh failure", func(o *configuration.Observation) { o.RefreshError = errors.New("partial") }},
		{"incomplete", func(o *configuration.Observation) { o.Receipt.Dimensions[0].Status = evidence.StatusFailed }},
		{"no receipt", func(o *configuration.Observation) { o.Receipt = nil }},
		{"duplicate dimensions", func(o *configuration.Observation) {
			o.Receipt.Dimensions = append(o.Receipt.Dimensions, o.Receipt.Dimensions[0])
		}},
		{"timestamp", func(o *configuration.Observation) { o.Receipt.Dimensions[0].ObservedAt = now.Add(-time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			obs := observed(d.Clone(), now)
			if err := obs.Validate(d, now); err != nil {
				t.Fatal(err)
			}
			tc.change(&obs)
			if err := obs.Validate(d, now); failure.Primary(err) != failure.CodeUnconfirmed {
				t.Errorf("invalid observation accepted: %v", err)
			}
		})
	}
	obs := observed(d, now)
	body, err := json.Marshal(obs)
	if err != nil || strings.Contains(string(body), "hostname") {
		t.Fatal("observation exposed raw configuration")
	}
}

func TestObservationKeepsOnlyConfirmedSessionEvidence(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	a := configuration.Archive{Environment: "lab", CacheDir: t.TempDir(), Now: func() time.Time { return at }}
	req := configuration.CollectionRequest{Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}}
	read := readFunc(func(context.Context, device.Device, cache.Mode) (configuration.Observation, error) {
		obs := observed(d, at)
		obs.HA = inventory.HAObservation{Role: firemon.HARoleActive, ObservedAt: at.Add(time.Minute)}
		obs.DeviceDNS = &firemon.DeviceDNS{ManagementIP: netip.MustParseAddr("192.0.2.9")}
		return obs, nil
	})
	set, err := configuration.Collect(t.Context(), a, req, read)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := a.OpenSnapshotSet(t.Context(), set.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := sealed.Members[0]
	if m.Config == nil || !m.Config.TimeZoneFallback || m.Evidence.HA.Valid() || m.HAIssue == "" || m.DNSIssue == "" || len(m.DeviceDNS) > 0 {
		t.Fatalf("failed optional probe affected evidence: %+v HA=%s DNS=%s", m.Evidence, m.HAIssue, m.DNSIssue)
	}
	n, err := a.UpdateCache(t.Context(), sealed, false)
	if err != nil || n != 1 {
		t.Fatalf("verified cache import = %d, %v", n, err)
	}
	sealed.Members[0].Device.Labels = map[string]string{"view": "other"}
	if _, err := a.UpdateCache(t.Context(), sealed, false); !errors.Is(err, snapshot.ErrCorrupt) {
		t.Fatalf("changed view accepted: %v", err)
	}
	failed, err := configuration.Collect(t.Context(), a, req, readFunc(func(context.Context, device.Device, cache.Mode) (configuration.Observation, error) {
		return observed(d, at), failure.New(failure.CodeClosed, "session closed")
	}))
	if err != nil || len(failed.Gaps) != 1 || failed.Members[0].Raw != "" || failed.Members[0].Config != nil {
		t.Fatalf("partial configuration survived failed read: %v", err)
	}
}

func TestFileMtimeCannotBePromotedToLiveEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := t.TempDir()
	path := filepath.Join(src, "edge-192.0.2.1.txt")
	if err := os.WriteFile(path, []byte("hostname edge\n"), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	a := configuration.Archive{Environment: "lab", CacheDir: t.TempDir()}
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	set, err := a.Import(ctx, configuration.ImportRequest{Directory: src, Scope: configuration.Scope{Targets: []configuration.Target{{Device: d}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, preview := range []bool{true, false} {
		if n, err := a.UpdateCache(ctx, set, preview); err != nil || n != 0 {
			t.Fatalf("file mtime entered cache: %d %v", n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(a.CacheDir, "configurations")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cache created: %v", err)
	}
	set.Members[0].TimeBasis = "observation"
	if _, err := a.UpdateCache(ctx, set, false); !errors.Is(err, snapshot.ErrCorrupt) {
		t.Fatalf("modified basis accepted: %v", err)
	}
}
