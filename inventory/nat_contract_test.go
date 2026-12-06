package inventory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/traffic"
)

func TestInventory_LookupNAT(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorHillstone})
	if err != nil {
		t.Fatal(err)
	}
	gap := inventory.CoverageGap{Member: "peer", Reason: "no_member_configuration"}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{CoverageGaps: []inventory.CoverageGap{gap}})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := traffic.ParseAddressSet("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	req := inventory.NATQuery{Address: addr}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := inv.LookupNAT(ctx, req); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup: %v", err)
	}
	got, err := inv.LookupNAT(t.Context(), req)
	if err != nil || got.CheckedMembers != 1 || len(got.Mappings)+len(got.Candidates) != 0 || len(got.CoverageGaps) != 1 || got.CoverageGaps[0] != gap {
		t.Fatalf("empty lookup: %+v, %v", got, err)
	}
}
