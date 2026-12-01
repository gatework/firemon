package filestore_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/hits"
)

func TestLatestHitsOrdersObservationsWithinSecond(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := filestore.New(dir, netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0).UTC()
	snap := hits.Snapshot{Firewall: "member", Taken: at.Add(time.Millisecond)}
	if err := store.SaveHits(t.Context(), snap.Firewall, snap); err != nil {
		t.Fatal(err)
	}
	earlier := snap
	earlier.Taken = at
	if err := store.SaveHits(t.Context(), earlier.Firewall, earlier); err != nil {
		t.Fatal(err)
	}
	got, err := store.LatestHits(t.Context(), snap.Firewall)
	if err != nil || !got.Taken.Equal(snap.Taken) {
		t.Fatalf("latest observation %s, want %s: %v", got.Taken, snap.Taken, err)
	}
	// The old filename lost the fractional part, but the JSON retained it.
	legacy := snap
	legacy.Taken = at.Add(50 * time.Millisecond)
	body, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, snap.Firewall, "hits", at.Format("20060102T150405Z")+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = store.LatestHits(t.Context(), snap.Firewall)
	if err != nil || !got.Taken.Equal(legacy.Taken) {
		t.Fatalf("legacy observation %s, want %s: %v", got.Taken, legacy.Taken, err)
	}
}

func TestSaveHitsAttributesMemberAndConfiguration(t *testing.T) {
	t.Parallel()
	store, err := filestore.New(t.TempDir(), netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := store.Save(t.Context(), filestore.Snapshot{Device: "member", Host: "192.0.2.11", Config: &firemon.Config{Vendor: firemon.VendorPaloAlto}, Raw: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	snap := hits.Snapshot{Taken: time.Unix(1_800_000_000, 0), Counters: []hits.Counter{{Rule: "web", Hits: 9}}}
	if err := store.SaveHits(t.Context(), cfg.Device, snap); err != nil {
		t.Fatal(err)
	}
	got, err := store.LatestHits(t.Context(), cfg.Device)
	if err != nil || got.Firewall != cfg.Device || got.Fingerprint != cfg.Fingerprint || got.Vendor != cfg.Vendor || got.Host != cfg.Host {
		t.Fatalf("stored counter attribution: %+v, %v", got, err)
	}
	snap.Firewall = "another-member"
	if err := store.SaveHits(t.Context(), cfg.Device, snap); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("foreign member in counter store: %v", err)
	}
	snap.Firewall, snap.Host = cfg.Device, "192.0.2.12"
	if err := store.SaveHits(t.Context(), cfg.Device, snap); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("foreign management address in counter store: %v", err)
	}
	revised, err := firemon.Compile(&firemon.Config{Vendor: cfg.Vendor, Hostname: "revised"})
	if err != nil {
		t.Fatal(err)
	}
	snap.Host, snap.Fingerprint, snap.Taken = "::ffff:192.0.2.11", revised.Fingerprint(), snap.Taken.Add(time.Hour)
	if err := store.SaveHits(t.Context(), cfg.Device, snap); err != nil {
		t.Fatal(err)
	}
	got, err = store.LatestHits(t.Context(), cfg.Device)
	if err != nil || got.Host != cfg.Host || got.Fingerprint != revised.Fingerprint() || got.MatchesConfig(cfg.Vendor, cfg.Fingerprint) {
		t.Fatalf("observed configuration was replaced by the cached baseline: %+v, %v", got, err)
	}
}

func TestSaveHitsKeepsOneImmutableObservation(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"precise", "legacy"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			store, err := filestore.New(root, netconnector.PrivateFiles{})
			if err != nil {
				t.Fatal(err)
			}
			at := time.Unix(1_800_000_000, 999).UTC()
			record := hits.Snapshot{Firewall: "member", Taken: at, ImportedAt: at.Add(time.Hour), Since: at.Add(-90 * 24 * time.Hour),
				Counters: []hits.Counter{{Rule: "web", Hits: 12, LastHit: at}, {Rule: "ssh"}}}
			dir := filepath.Join(root, record.Firewall, "hits")
			if format == "legacy" {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				body, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, at.Format("20060102T150405Z")+".json"), body, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := store.SaveHits(t.Context(), record.Firewall, record); err != nil {
				t.Fatal(err)
			}
			retry := record
			retry.ImportedAt = at.Add(2 * time.Hour)
			retry.Counters = slices.Clone(record.Counters)
			retry.Counters[0].LastHit = at.In(time.FixedZone("local", 3600))
			slices.Reverse(retry.Counters)
			if err := store.SaveHits(t.Context(), record.Firewall, retry); err != nil {
				t.Fatalf("equivalent retry: %v", err)
			}
			retry.Counters[1].Hits, retry.Counters[1].LastHit = 0, time.Time{}
			if err := store.SaveHits(t.Context(), record.Firewall, retry); !errors.Is(err, filestore.ErrChanged) {
				t.Errorf("conflicting zero on the same observation: %v", err)
			}
			saved, err := store.LatestHits(t.Context(), record.Firewall)
			if err != nil || !saved.ImportedAt.Equal(record.ImportedAt) || saved.Judge("web", 30*24*time.Hour) != hits.VerdictUsed {
				t.Errorf("original collection changed: %+v, %v", saved, err)
			}
			files, err := filepath.Glob(filepath.Join(dir, "*.json"))
			if err != nil || len(files) != 1 {
				t.Fatalf("stored observations %d, want 1: %v", len(files), err)
			}
		})
	}
}
