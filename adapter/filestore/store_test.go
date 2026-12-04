package filestore_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/vendors/hillstone"
)

func TestStore_SaveLoad(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vendors", "hillstone", "testdata", "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Skip("no time zone database")
	}
	cfg, err := hillstone.New(hillstone.Options{Location: loc}).Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	s, err := filestore.New(filepath.Join(t.TempDir(), "snapshots"), netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.Save(t.Context(), filestore.Snapshot{Device: "fw1", Host: "192.0.2.1", CollectedAt: time.Unix(0, 0).UTC(), Config: cfg, Raw: string(raw)})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := s.Load(t.Context(), "fw1")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Fingerprint != saved.Fingerprint || loaded.Config.Location.String() != "Asia/Shanghai" || len(loaded.Config.Rules) != len(cfg.Rules) {
		t.Fatalf("loaded %+v", loaded)
	}
	text, err := s.Raw(t.Context(), "fw1")
	if err != nil || text != string(raw) {
		t.Fatalf("raw: %v", err)
	}
	list, err := s.List(t.Context())
	if err != nil || len(list) != 1 || list[0].Device != "fw1" {
		t.Fatalf("list %v %v", list, err)
	}
}

func TestStore_Errors(t *testing.T) {
	t.Parallel()
	s, err := filestore.New(t.TempDir(), netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(t.Context(), "missing"); !errors.Is(err, filestore.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := s.Load(t.Context(), "../etc"); !errors.Is(err, filestore.ErrInvalidName) {
		t.Errorf("traversal: %v", err)
	}
}

func TestStore_BoundCollection(t *testing.T) {
	t.Parallel()
	store, err := filestore.New(t.TempDir(), netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	snap := filestore.Snapshot{Device: "edge", Host: "::ffff:192.0.2.1", Raw: "baseline", Config: &firemon.Config{Vendor: firemon.VendorHillstone}}
	saved, err := store.Save(ctx, snap)
	if err != nil || saved.Host != "192.0.2.1" {
		t.Errorf("initial binding: host %q, %v", saved.Host, err)
	}
	for _, tt := range []struct {
		name   string
		host   string
		vendor firemon.Vendor
	}{
		{"different address", "192.0.2.2", firemon.VendorHillstone},
		{"missing address", "", firemon.VendorHillstone},
		{"different vendor", "192.0.2.1", firemon.VendorPaloAlto},
	} {
		other := filestore.Snapshot{Device: snap.Device, Host: tt.host, Config: &firemon.Config{Vendor: tt.vendor}, Raw: tt.name}
		if _, err := store.Save(ctx, other); !errors.Is(err, filestore.ErrChanged) {
			t.Errorf("%s reassigned bound snapshot: %v", tt.name, err)
		}
		if raw, err := store.Raw(ctx, snap.Device); err != nil || raw != snap.Raw {
			t.Errorf("%s lost original collection: %q, %v", tt.name, raw, err)
		}
	}
	snap.Host, snap.Raw = "192.0.2.1", "same device"
	if _, err := store.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
}

// A snapshot stored by another model version is reported stale, with its
// metadata, so the caller parses the raw text again.
func TestStore_StaleModel(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vendors", "hillstone", "testdata", "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	book, err := firemon.ParseServiceBook([]byte(`{"MODEL-SVC":["tcp/9443"]}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := hillstone.New(hillstone.Options{Services: book}).Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "snapshots")
	s, err := filestore.New(root, netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(t.Context(), filestore.Snapshot{Device: "fw1", Config: cfg, Raw: string(raw)}); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(root, "fw1", "meta.json")
	body, err := os.ReadFile(meta)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(body), fmt.Sprintf(`"model": %d`, firemon.ModelVersion), `"model": 1`, 1)
	if err := os.WriteFile(meta, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Load(t.Context(), "fw1")
	if !errors.Is(err, filestore.ErrStale) || snap.Vendor != firemon.VendorHillstone {
		t.Fatalf("stale snapshot: %v %+v", err, snap)
	}
	if snap.Raw != string(raw) {
		t.Fatal("stale generation did not retain its own raw configuration")
	}
	// This collection has no separate service book, like legacy writers.
	if svc, ok := snap.ServiceBook.Lookup("MODEL-SVC"); !ok || svc.String() != "tcp/9443" {
		t.Fatalf("stale generation lost its predefined object: %s, %t", svc, ok)
	}
	// Losing the archived bytes invalidates even a previously recovered model.
	snap.Config = cfg
	s.RememberRecovery(t.Context(), snap)
	files, err := filepath.Glob(filepath.Join(root, "fw1", "*.raw.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one archived source: %v %v", files, err)
	}
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if unusable, err := s.Load(t.Context(), "fw1"); !errors.Is(err, filestore.ErrMissingRaw) || unusable.Config != nil {
		t.Fatalf("missing evidence returned a model: %v", err)
	}
	newer := filestore.Snapshot{Device: "fw1", Config: cfg, Raw: "new collection", CollectedAt: time.Unix(2, 0)}
	if _, err := s.Save(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	snap.Config = cfg
	upgraded, err := s.Save(t.Context(), snap)
	if err != nil || !upgraded.CollectedAt.Equal(newer.CollectedAt) {
		t.Fatalf("model refresh replaced a newer collection: %v %+v", err, upgraded)
	}
}

type failingFiles struct {
	netconnector.PrivateFiles
	failAt int
	writes int
}

func (f *failingFiles) Write(ctx context.Context, path string, b []byte) error {
	f.writes++
	if f.writes == f.failAt {
		return errors.New("injected write failure")
	}
	return f.PrivateFiles.Write(ctx, path, b)
}

func TestStore_PublicationKeepsPreviousGeneration(t *testing.T) {
	t.Parallel()
	files := &failingFiles{}
	root := t.TempDir()
	s, err := filestore.New(root, files)
	if err != nil {
		t.Fatal(err)
	}
	snap := filestore.Snapshot{Device: "fw", Config: &firemon.Config{Vendor: firemon.VendorHillstone, Hostname: "old"}, Raw: "old"}
	old, err := s.Save(t.Context(), snap)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 3; n++ {
		files.writes, files.failAt = 0, n
		snap.Config = &firemon.Config{Vendor: firemon.VendorHillstone, Hostname: "new"}
		snap.Raw = "new"
		if _, err = s.Save(t.Context(), snap); err == nil {
			t.Fatalf("write %d should fail", n)
		}
		got, err := s.Load(t.Context(), "fw")
		if err != nil || got.Fingerprint != old.Fingerprint {
			t.Fatalf("write %d changed current configuration: %v", n, err)
		}
		if raw, err := s.Raw(t.Context(), "fw"); err != nil || raw != "old" {
			t.Fatalf("write %d changed current raw: %q %v", n, raw, err)
		}
	}
	// Historical devices stored the two files by their fixed names.
	meta, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(old.Config)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"meta.json": meta, "config.json": cfg, "raw.txt": []byte("old")} {
		if err := os.WriteFile(filepath.Join(root, "fw", name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Load(t.Context(), "fw"); err != nil || got.Fingerprint != old.Fingerprint {
		t.Fatalf("legacy snapshot: %v %+v", err, got)
	}
}

func TestStore_ConcurrentPublication(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	s1, err := filestore.New(root, netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := filestore.New(root, netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, s := range []*filestore.Store{s1, s2} {
		wg.Go(func() {
			for n := range 4 {
				generation := fmt.Sprintf("%p-%d", s, n)
				snap := filestore.Snapshot{Device: "fw", Host: "192.0.2.1", File: generation, Raw: generation,
					Config: &firemon.Config{Hostname: generation, Vendor: firemon.VendorHillstone}}
				if _, err := s.Save(t.Context(), snap); err != nil {
					t.Error(err)
					return
				}
				got, err := s.Load(t.Context(), "fw")
				if err != nil || got.Config.Hostname != got.File {
					t.Errorf("mixed generation: %+v, %v", got, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestStore_RefreshRequiresSelectedDeviceAndGeneration(t *testing.T) {
	t.Parallel()
	s, err := filestore.New(t.TempDir(), netconnector.PrivateFiles{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	a := filestore.Snapshot{Device: "edge", Host: "192.0.2.1", Raw: "a", Config: &firemon.Config{Vendor: firemon.VendorHillstone}}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := s.Refresh(ctx, a, nil)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	var created, conflicts int
	for err := range results {
		switch {
		case err == nil:
			created++
		case errors.Is(err, filestore.ErrChanged):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if created != 1 || conflicts != 1 {
		t.Fatalf("concurrent first refresh: %d created, %d conflicts", created, conflicts)
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("selecting snapshot: %v", err)
	}
	b := a
	b.Host, b.Raw = "192.0.2.2", "b"
	if _, err := s.Refresh(ctx, b, &list[0]); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("refresh changed management identity: %v", err)
	}
	a.Host = "::ffff:192.0.2.1"
	a, err = s.Refresh(ctx, a, &list[0])
	if err != nil || a.Host != "192.0.2.1" {
		t.Fatalf("equivalent host: %s, %v", a.Host, err)
	}
	b.Host = a.Host
	if _, err := s.Save(ctx, b); err != nil {
		t.Fatal(err)
	}
	a.Raw = "old device readback"
	if _, err := s.Refresh(ctx, a, &list[0]); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("stale device replaced the new collection: %v", err)
	}
	got, err := s.Raw(ctx, b.Device)
	if err != nil || got != "b" {
		t.Fatalf("concurrent collection was lost: %q, %v", got, err)
	}
}
