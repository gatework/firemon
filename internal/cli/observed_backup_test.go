package cli_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon/platform"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
)

func fixtureObservationTime() time.Time {
	return time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
}

// Offline cache tests need a collector receipt. An arbitrary file mtime
// must never seed the runtime cache.
func observedBackup(t *testing.T, dir string, at time.Time) string {
	t.Helper()
	ctx := t.Context()
	source, err := backup.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var devices []device.Device
	var data []string
	for _, r := range source.Records() {
		raw, _, _, err := source.Read(ctx, r.Host, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := platform.IdentifyConfig(raw)
		if !v.Valid() {
			t.Fatalf("unrecognized synthetic vendor for %s", r.Name)
		}
		devices = append(devices, device.Device{ID: r.Name, Name: r.Name, Mgmt: r.Host, Platform: v.PlatformKey()})
		data = append(data, raw)
	}
	if err := backup.Begin(ctx, st, devices); err != nil {
		t.Fatal(err)
	}
	var rows []backup.FileReceipt
	for i, d := range devices {
		row, err := backup.Save(ctx, st, d, []byte(data[i]), at, cache.SourceCollected)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := backup.Finish(ctx, st, rows); err != nil {
		t.Fatal(err)
	}
	return st.Root()
}
