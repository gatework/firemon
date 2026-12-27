package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/archive"
)

func TestCollectionRetainsMultiSystemRawAndReportsAnalysisGap(t *testing.T) {
	t.Parallel()
	var out, log bytes.Buffer
	o, cmd, devices := collectionFixture(t.Context(), t, &out, &log)
	o.json = true
	d := devices[0]
	d.Platform = "palo_alto"
	raw := "set vsys red address x ip-netmask 192.0.2.1/32\nset vsys blue address x ip-netmask 198.51.100.1/32\n"
	now := time.Now().UTC()
	reader := collectReadFunc(func(_ context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
		return liveConfig(d, now, raw), nil
	})
	if err := o.collectBatch(cmd, reader, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Result struct {
			Collected int
			Snapshot  string `json:"snapshot_id"`
			Gaps      []configuration.Gap
		}
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Result.Collected != 1 || report.Result.Snapshot == "" || len(report.Result.Gaps) != 1 || report.Result.Gaps[0].Reason != "multiple_virtual_systems" {
		t.Fatalf("collection %#v %s", report.Result, log.String())
	}
	s, err := (configuration.Archive{CacheDir: o.profile.CacheDir, Environment: o.profile.Name}).OpenSnapshotSet(t.Context(), report.Result.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	m := s.Members[0]
	if m.Raw != raw || len(m.Views) != 2 || m.Config != nil || !m.Evidence.CollectedAt.Equal(now) {
		t.Fatalf("archive member %v %v", m.Device, m.Evidence)
	}
}

func liveConfig(target device.Device, at time.Time, raw string) archive.Observation {
	return archive.Observation{Text: raw, Digest: evidence.DigestString(raw), RecordedAt: at, Receipt: &cache.Receipt{Device: target, Source: cache.SourceCollected, Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Source: cache.SourceCollected, ObservedAt: at, Status: evidence.StatusComplete}}}}
}
