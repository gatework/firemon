package netconnector_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
)

func TestFirewallSelectionHint(t *testing.T) {
	t.Parallel()
	members := []device.Device{
		{ID: "switch", Platform: "cisco_ios", Mgmt: netip.MustParseAddr("192.0.2.1")},
		{ID: "east", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.2")},
		{ID: "west", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.3")},
	}
	inv, _ := device.New(members)
	filter := netconnector.FirewallFilter{}
	_, _, err := filter.Select(inv, device.Selector{})
	if err == nil || strings.Contains(err.Error(), "--host") {
		t.Fatalf("expected a single-device selector for ambiguous matches, got %v", err)
	}
	_, raw, ok := strings.Cut(err.Error(), "--select ")
	if !ok {
		t.Fatalf("missing --select example: %v", err)
	}
	sel, err := device.ParseSelection([]string{raw}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found, vendor, err := filter.Select(inv, sel)
	if err != nil || found.ID != "east" || vendor != firemon.VendorHillstone {
		t.Fatalf("hint %q selected %s (%v): %v", raw, found.ID, vendor, err)
	}
	filter.Host = members[0].Mgmt
	if _, _, err := filter.Select(inv, device.Selector{}); err == nil {
		t.Fatal("unsupported device passed firewall selection")
	}
}
