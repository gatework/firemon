package filestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
)

func TestParsedReuseAndRecovery(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	files := netconnector.PrivateFiles{}
	var parsed atomic.Int64
	parse := func(ctx context.Context, raw string) (*firemon.Config, error) {
		parsed.Add(1)
		return &firemon.Config{Vendor: firemon.VendorHillstone, Hostname: raw, TimeZone: "UTC", Location: time.UTC}, ctx.Err()
	}
	get := func(ctx context.Context, raw, zone string, book firemon.ServiceBook) (*firemon.Config, error) {
		return filestore.Parsed(ctx, root, files, firemon.VendorHillstone, zone, book, raw, parse)
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			cfg, err := get(t.Context(), "edge", "UTC", nil)
			if err != nil || cfg == nil || cfg.Hostname != "edge" || cfg.Location != time.UTC {
				t.Errorf("concurrent result: %v %v", cfg, err)
			}
		})
	}
	readers.Wait()
	if parsed.Load() != 1 {
		t.Fatalf("unchanged vendor syntax parsed %d times", parsed.Load())
	}
	entries, err := filepath.Glob(filepath.Join(root, ".parsed", "*.config"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("cached configurations: %v %v", entries, err)
	}
	b, err := os.ReadFile(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err := os.WriteFile(entries[0], b, 0600); err != nil {
		t.Fatal(err)
	}
	book, err := firemon.ParseServiceBook([]byte(`{"new":["tcp/18000"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct {
		raw, zone string
		book      firemon.ServiceBook
	}{{"edge", "UTC", nil}, {"edge ", "UTC", nil}, {"edge", "Asia/Shanghai", nil}, {"edge", "UTC", book}} {
		if _, err := get(t.Context(), input.raw, input.zone, input.book); err != nil {
			t.Fatal(err)
		}
	}
	if parsed.Load() != 5 {
		t.Fatalf("corruption, exact text, zone and service changes require fresh syntax, parsed=%d", parsed.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := get(ctx, "edge", "UTC", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read returned a cached object")
	}
}

func TestUnchangedSnapshotOnlyPublishesObservation(t *testing.T) {
	t.Parallel()
	files := &failingFiles{}
	s, err := filestore.New(t.TempDir(), files)
	if err != nil {
		t.Fatal(err)
	}
	snap := filestore.Snapshot{Device: "edge", Host: "192.0.2.1", Config: &firemon.Config{Vendor: firemon.VendorHillstone}, Raw: "baseline", CollectedAt: time.Unix(10, 0).UTC(), Persistence: "failed"}
	before, err := s.Save(t.Context(), snap)
	if err != nil {
		t.Fatal(err)
	}
	files.writes = 0
	snap.CollectedAt = snap.CollectedAt.Add(time.Minute)
	snap.Persistence = ""
	after, err := s.Refresh(t.Context(), snap, &before)
	if err != nil || files.writes != 1 || after.Persistence != "failed" || after.Fingerprint != before.Fingerprint || after.CollectedAt.Equal(before.CollectedAt) {
		t.Fatalf("repeat observation: writes %d, snapshot %+v, error %v", files.writes, after, err)
	}
	pending, err := s.MarkPending(t.Context(), after, snap.Host, snap.CollectedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	snap.File = "some-backup"
	if _, err := s.Refresh(t.Context(), snap, &pending); !errors.Is(err, filestore.ErrPending) {
		t.Fatalf("backup cleared unresolved device write: %v", err)
	}
	snap.File = ""
	if _, err := s.Refresh(t.Context(), snap, &pending); !errors.Is(err, filestore.ErrPending) {
		t.Fatalf("old observation cleared unresolved device write: %v", err)
	}
	snap.CollectedAt = snap.CollectedAt.Add(time.Hour)
	snap.Raw = strings.ToUpper(snap.Raw)
	if _, err := s.Refresh(t.Context(), snap, &pending); err != nil {
		t.Fatalf("fresh live observation: %v", err)
	}
}
