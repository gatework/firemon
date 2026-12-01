package cli

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/bootstrap"
)

func TestSnapshotRefreshDoesNotReplaceConcurrentCollection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	o := &options{store: t.TempDir(), device: deviceFlags{host: "192.0.2.1"}, deps: &Deps{Now: time.Now}}
	s, err := bootstrap.OpenSnapshots(o.store)
	if err != nil {
		t.Fatal(err)
	}
	snap := filestore.Snapshot{Device: "edge", Host: o.device.host, Config: &firemon.Config{Vendor: firemon.VendorHillstone}, Raw: "baseline"}
	if _, err := s.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
	refresh := o.snapshotRefresh(ctx, "", bootstrap.Platform{Vendor: snap.Config.Vendor})
	if refresh == nil {
		t.Fatal("snapshot was not selected")
	}
	snap.Raw = "independent collection"
	if _, err := s.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if ok, err := refresh(ctx, snap.Config, "earlier device readback"); ok || !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("stale refresh: updated %t, %v", ok, err)
	}
	if raw, err := s.Raw(ctx, snap.Device); err != nil || raw != snap.Raw {
		t.Fatalf("selected snapshot: %q, %v", raw, err)
	}
}
