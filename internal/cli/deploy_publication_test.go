package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
)

func TestPublicationRefusesConcurrentMemberCollection(t *testing.T) {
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
	publication, release, err := o.preparePublication(ctx, o.store, bootstrap.Platform{Vendor: snap.Config.Vendor}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	snap.Raw = "independent collection"
	if _, err := s.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := publication.Begin(ctx, nil, "", time.Time{}, time.Now()); !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("superseded baseline opened for writes: %v", err)
	}
	if raw, err := s.Raw(ctx, snap.Device); err != nil || raw != snap.Raw {
		t.Fatalf("selected snapshot: %q, %v", raw, err)
	}
}

func TestPublicationChoosesPhysicalMember(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "inventory.yml")
	if err := os.WriteFile(path, []byte("firewalls:\n  - {name: primary, host: 192.0.2.1}\n  - {name: peer, host: 192.0.2.2}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target, err := netconnector.Target(firemon.VendorHillstone, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	aliases := []filestore.Snapshot{
		{Device: "old", Vendor: firemon.VendorHillstone, Host: "192.0.2.1"},
		{Device: "primary", Vendor: firemon.VendorHillstone, Host: "::ffff:192.0.2.1"},
	}
	for _, tc := range []struct {
		roster, explicit string
		snaps            []filestore.Snapshot
		want             string
	}{
		{"", "", nil, target.ID},
		{"", "", aliases[:1], "old"},
		{"", "", aliases, ""},
		{path, "", aliases, "primary"},
		{path, "peer", aliases, ""},
		{"", "new", aliases, "new"},
		{"", "../other", nil, ""},
	} {
		o := &options{inventoryFile: tc.roster}
		got, _, err := o.publicationMember(t.Context(), tc.explicit, target, firemon.VendorHillstone, tc.snaps)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("roster %q explicit %q aliases %d: got %q, err %v", tc.roster, tc.explicit, len(tc.snaps), got, err)
		}
	}
}
