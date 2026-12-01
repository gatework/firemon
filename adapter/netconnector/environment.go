package netconnector

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/gatework/firemon"
	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/archive"
)

// OpenConfigurations opens the shared configuration source for firewall reads.
func OpenConfigurations(ctx context.Context, env nboot.Env, profile nboot.Environment) (*ncboot.Configurations, error) {
	return ncboot.OpenConfigurations(ctx, env, profile)
}

// ReadConfiguration observes the selected inventory member. Explicit PAN-OS
// collection records the firmware evidence used by deployment prechecks.
func ReadConfiguration(ctx context.Context, src *ncboot.Configurations, env nboot.Env, profile nboot.Environment, target device.Device, mode cache.Mode) (archive.Observation, error) {
	if mode != cache.ModeLive || target.Platform != firemon.VendorPaloAlto.PlatformKey() {
		return src.Read(ctx, target, mode)
	}
	member, ok := src.Inventory.ByAddr(target.Mgmt)
	if !ok || member.ID != target.ID || member.Platform != target.Platform {
		return archive.Observation{}, fmt.Errorf("device %s is outside the selected inventory", target.Mgmt)
	}
	a, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		return archive.Observation{}, err
	}
	return a.Observe(ctx, member, member.Labels["view"], mode, profile.ConfigTTL, func(ctx context.Context) (string, error) {
		dialer, err := ncboot.FromEnvironment(ctx, env, profile)
		if err != nil {
			return "", err
		}
		c := Client{d: dialer, dev: member, vendor: firemon.VendorPaloAlto}
		return c.RunningConfig(ctx)
	})
}

// SelectFirewall resolves one supported inventory member before any connection.
func SelectFirewall(inv *device.Inventory, sel device.Selector, host netip.Addr) (device.Device, firemon.Vendor, error) {
	return (FirewallFilter{Host: host}).Select(inv, sel)
}

// FirewallFilter narrows an inventory selection to supported firewall identities.
type FirewallFilter struct {
	Host   netip.Addr
	Vendor firemon.Vendor
}

// Match reports whether a supported device satisfies both restrictions.
func (f FirewallFilter) Match(d device.Device) bool {
	v, ok := FirewallVendor(d.Platform)
	return ok && (f.Vendor == firemon.VendorUnset || v == f.Vendor) && (!f.Host.IsValid() || d.Mgmt.Unmap() == f.Host.Unmap())
}

// Select requires exactly one matching firewall.
func (f FirewallFilter) Select(inv *device.Inventory, sel device.Selector) (device.Device, firemon.Vendor, error) {
	var found device.Device
	var selectedVendor firemon.Vendor
	for _, d := range inv.Select(sel) {
		if !f.Match(d) {
			continue
		}
		v, _ := FirewallVendor(d.Platform)
		if found.Mgmt.IsValid() {
			return found, selectedVendor, fmt.Errorf("匹配多台防火墙，请用 --select 或 --host 选择一台")
		}
		found, selectedVendor = d, v
	}
	if !found.Mgmt.IsValid() {
		return found, selectedVendor, fmt.Errorf("环境内没有匹配的防火墙")
	}
	return found, selectedVendor, nil
}

// FirewallVendor maps a supported inventory platform to its policy vendor.
func FirewallVendor(platform string) (firemon.Vendor, bool) {
	switch platform {
	case "hillstone":
		return firemon.VendorHillstone, true
	case "palo_alto":
		return firemon.VendorPaloAlto, true
	default:
		var zero firemon.Vendor
		return zero, false
	}
}
