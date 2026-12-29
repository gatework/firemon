package netconnector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/platform"
	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/admission"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/recording"
)

// RoleConfigurations reads managed firewall configurations and live HA evidence.
// Use OpenRoleConfigurations to select an inventory before reading.
type RoleConfigurations struct {
	source *collection.Configurations
}

// OpenConfigurations opens the shared configuration source for firewall reads.
func OpenConfigurations(ctx context.Context, env nboot.Env, profile nboot.Environment) (*collection.Configurations, error) {
	return collection.OpenConfigurations(ctx, env, profile, environmentPort(env, profile))
}

// OpenRoleConfigurations also supports the collection of same-session HA roles.
func OpenRoleConfigurations(ctx context.Context, env nboot.Env, profile nboot.Environment) (*RoleConfigurations, error) {
	source, err := OpenConfigurations(ctx, env, profile)
	if err != nil {
		return nil, err
	}
	return &RoleConfigurations{source: source}, nil
}

// Inventory returns the inventory used for all configuration and HA reads.
func (c *RoleConfigurations) Inventory() *device.Inventory { return c.source.Inventory() }

// Read resolves the configuration without probing the HA role.
func (c *RoleConfigurations) Read(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
	obs, err := c.source.Read(ctx, d, mode)
	if err != nil {
		obs.Text = ""
	}
	return obs, err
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
			return found, selectedVendor, fmt.Errorf("匹配多台防火墙，请按设备 ID 选择一台，例如 --select id=%s", found.ID)
		}
		found, selectedVendor = d, v
	}
	if !found.Mgmt.IsValid() {
		return found, selectedVendor, errors.New("设备清单中没有匹配的防火墙，请核对选择条件和设备平台")
	}
	return found, selectedVendor, nil
}

// FirewallVendor maps a supported inventory platform to its policy vendor.
func FirewallVendor(key string) (firemon.Vendor, bool) {
	for _, vendor := range platform.Vendors() {
		if key != "" && key == platform.DeploymentFor(vendor).Platform {
			return vendor, true
		}
	}
	return firemon.VendorUnset, false
}

func environmentPort(env nboot.Env, profile nboot.Environment) ops.Dialer {
	target := recording.Target{Root: env.DataRoot(), Home: env.Home, Module: "firemon", Environment: profile.Name}
	return readPort{dialer: ncboot.EnvironmentPort(env, profile, ncboot.WithRecorderProvider(target.Recorder)), profile: profile}
}

// readPort is used only by managed configuration and counter reads. Cache
// hits never open a session. Reviewed changes use the separate deployment port.
type readPort struct {
	dialer  ops.Dialer
	profile nboot.Environment
}

func (p readPort) CheckCredentials(ctx context.Context, d device.Device) error {
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		return err
	}
	return p.dialer.CheckCredentials(ctx, d)
}

func (p readPort) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (opErr, closeErr error) {
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		return err, nil
	}
	if _, bound := admission.Current(ctx); bound || p.profile.Paths.Dir == "" {
		return p.dialer.Open(ctx, d, run)
	}
	// A direct search or counter lookup has no surrounding collect batch.
	ctx, finish, err := nboot.BeginCollection(ctx, &p.profile, "firemon", "", 1)
	if err != nil {
		return err, nil
	}
	defer finish()
	return p.dialer.Open(ctx, d, run)
}

// LocalCollection applies the foreground read-only pool after fleet selection.
func LocalCollection(ctx context.Context, workers int) (context.Context, error) {
	return ncboot.LocalCollection(ctx, workers)
}
