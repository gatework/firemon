package platform_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/platform"
)

func TestDeploymentFor(t *testing.T) {
	t.Parallel()
	want := map[firemon.Vendor]firemon.DeploymentProfile{
		firemon.VendorHillstone: {Platform: "hillstone"},
		firemon.VendorPaloAlto:  {Platform: "palo_alto", CandidateBoundary: "commit", OptionalVersion: true},
	}
	vendors := platform.Vendors()
	if !slices.Equal(vendors, []firemon.Vendor{firemon.VendorHillstone, firemon.VendorPaloAlto}) {
		t.Fatalf("physical vendor order: %v", vendors)
	}
	for _, vendor := range vendors {
		profile := platform.DeploymentFor(vendor)
		if profile != want[vendor] || profile.Platform != vendor.PlatformKey() {
			t.Errorf("deployment for %s: %+v", vendor, profile)
		}
		p, err := platform.For(vendor, platform.Options{})
		if err != nil {
			t.Fatal(err)
		}
		script := p.DeploymentScript(design.Script{Commands: []string{"forward"}, Rollback: []string{"inverse"}})
		if boundary := profile.CandidateBoundary; boundary != "" {
			if len(script.Commands) != 2 || script.Commands[1].Text != boundary || len(script.Rollback) != 2 || script.Rollback[1].Text != boundary {
				t.Errorf("%s: mismatched transaction boundaries: %+v", vendor, script)
			}
		}
	}
	vendors[0] = firemon.VendorUnset
	if platform.Vendors()[0] != firemon.VendorHillstone {
		t.Fatal("exposed mutable registration state")
	}
	for _, vendor := range []firemon.Vendor{firemon.VendorUnset, firemon.VendorAliyunCloudFW, firemon.Vendor(255)} {
		if got := platform.DeploymentFor(vendor); got != (firemon.DeploymentProfile{}) {
			t.Errorf("%s unexpectedly deployable: %+v", vendor, got)
		}
		if _, err := platform.For(vendor, platform.Options{}); !errors.Is(err, platform.ErrVendor) {
			t.Errorf("%s accepted as device: %v", vendor, err)
		}
	}
}

func TestIdentifyConfigInDeviceOrder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want firemon.Vendor
		zone string
	}{
		{"other\nStoneOS 5.5\nset deviceconfig system timezone Asia/Tokyo", firemon.VendorHillstone, ""},
		{"other\nset deviceconfig system timezone Asia/Tokyo\nStoneOS 5.5", firemon.VendorPaloAlto, "Asia/Tokyo"},
		{"unrecognized", firemon.VendorUnset, ""},
	} {
		if got, zone := platform.IdentifyConfig(tc.text); got != tc.want || zone != tc.zone {
			t.Errorf("identified %q as %s in %q", tc.text, got, zone)
		}
	}
}

func TestFor(t *testing.T) {
	t.Parallel()
	for _, v := range platform.Vendors() {
		p, err := platform.For(v, platform.Options{})
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if p.Vendor != v || p.Parse == nil || p.Render == nil || p.DeployCommands == nil || p.ParseHits == nil || p.HARole == nil {
			t.Fatalf("%s: incomplete platform %+v", v, p)
		}
		target, err := p.MigrationTarget()
		if err != nil || target.Vendor != v || target.Parse == nil {
			t.Fatalf("%s: migration target %+v, %v", v, target, err)
		}
	}
	for _, v := range []firemon.Vendor{firemon.VendorUnset, firemon.Vendor(99)} {
		if _, err := platform.For(v, platform.Options{}); !errors.Is(err, platform.ErrVendor) {
			t.Fatalf("%q: error %v, want ErrVendor", v, err)
		}
	}
}

// HA roles come from the device prompt; PAN-OS can also read the local
// state from "show high-availability state".
func TestPlatform_HARole(t *testing.T) {
	t.Parallel()
	const panState = `Group 1:
  Mode: Active-Passive
  Local Information:
    Version: 1
    State: passive (last 2 days)
  Peer Information:
    Connection status: up
    State: active (last 2 days)
`
	tests := []struct {
		vendor         firemon.Vendor
		prompt, output string
		want           firemon.HARole
	}{
		{firemon.VendorHillstone, "CKG3-FW01(M)# ", "", firemon.HARoleActive},
		{firemon.VendorHillstone, "CKG3-FW02(B)#", "", firemon.HARoleStandby},
		{firemon.VendorHillstone, "CKG3-FW03#", "", firemon.HARoleUnknown},
		{firemon.VendorPaloAlto, "admin@PA-1(active)>", "", firemon.HARoleActive},
		{firemon.VendorPaloAlto, "admin@PA-2(passive)> ", "", firemon.HARoleStandby},
		{firemon.VendorPaloAlto, "admin@PA-2>", panState, firemon.HARoleStandby},
		{firemon.VendorPaloAlto, "admin@PA-3>", "HA not enabled", firemon.HARoleUnknown},
		{firemon.VendorPaloAlto, "admin@PA-4(non-functional)>", "", firemon.HARoleUnknown},
	}
	for _, tt := range tests {
		p, err := platform.For(tt.vendor, platform.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := p.HARole(tt.prompt, tt.output); got != tt.want {
			t.Errorf("%s %q: got %q, want %q", tt.vendor, tt.prompt, got, tt.want)
		}
	}
}

func TestDeviceDNSOnlyOnPANOS(t *testing.T) {
	t.Parallel()
	for _, v := range platform.Vendors() {
		p, err := platform.For(v, platform.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if v != firemon.VendorPaloAlto {
			if p.DeviceDNS != nil {
				t.Errorf("unexpected device DNS probe on %v", v)
			}
			continue
		}
		if p.DeviceDNS == nil || p.DeviceDNS.Command != "show dns-proxy fqdn all" || p.DeviceDNS.Parse == nil {
			t.Fatal("missing PAN-OS read-only DNS probe")
		}
	}
}
