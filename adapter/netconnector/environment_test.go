package netconnector_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/platform"
)

func TestFirewallVendor(t *testing.T) {
	t.Parallel()
	for _, vendor := range platform.Vendors() {
		key := platform.DeploymentFor(vendor).Platform
		if got, ok := netconnector.FirewallVendor(key); !ok || got != vendor {
			t.Errorf("inventory platform %q: %s, %t", key, got, ok)
		}
	}
	for _, key := range []string{"", "paloalto", "aliyun-cloudfw", "cisco_ios"} {
		if _, ok := netconnector.FirewallVendor(key); ok {
			t.Errorf("unexpected transport platform %q", key)
		}
	}
}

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
