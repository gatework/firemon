package cli

import (
	"cmp"
	"net/netip"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

func (o *options) single() bool {
	return o.file != "" || o.device.host != ""
}

// Policy and NAT lookups use the same configured standalone firewalls and HA primaries.
func isFleetLookup(cmd *cobra.Command) bool {
	return cmd.CommandPath() == "firemon search" || cmd.CommandPath() == "firemon nat"
}

func (o *options) canLookupArchive(cmd *cobra.Command) bool {
	return (isFleetLookup(cmd) || cmd.Name() == "objects") && !o.cloudInput() && !o.single() &&
		!o.noSettings && !o.read.Live && o.fleetProfile() == nil && o.fixedSet == nil &&
		o.read.Environment == "" && o.snapshotID == "" &&
		!cmd.Flags().Changed("environment") && !cmd.Flags().Changed("snapshot")
}

// checkFleet builds the inventory for one addressed firewall or the selected fleet.
func (o *options) checkFleet(cmd *cobra.Command) (*inventory.Inventory, map[string]bootstrap.Platform, map[string]*firemon.Firewall, error) {
	fws := map[string]*firemon.Firewall{}
	if o.single() {
		if o.device.host != "" && !o.read.Live {
			if err := o.checkPolicyTarget(cmd.Context(), memberIdentity{name: o.device.host, host: o.device.host}); err != nil {
				return nil, nil, nil, err
			}
		}
		loaded, p, err := o.load(cmd.Context())
		if err != nil {
			return nil, nil, nil, err
		}
		name := cmp.Or(loaded.Config.Hostname, "firewall")
		if o.evidence != nil && o.evidence.identity.Name != "" && o.inventoryFile != "" {
			name = o.evidence.identity.Name
		}
		host := cmp.Or(loaded.Host, o.device.host)
		member, zones, err := o.singleTopology(cmd.Context(), name, host)
		if err != nil {
			return nil, nil, nil, err
		}
		opts := inventory.Options{Now: o.deps.Now, Zones: zones, Live: o.read.Live}
		// A single-device access check evaluates every address. NAT already
		// searches its native tables in each VR without a synthetic owner.
		if cmd.Name() != "nat" {
			opts.Protections = []inventory.Protection{{Firewall: member.Name, Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}}
		}
		inv, err := inventory.New([]inventory.Member{{Name: member.Name, Cluster: member.Cluster, DeclaredRole: member.DeclaredRole, Host: host, DeviceDNS: loaded.DeviceDNS, Evidence: loaded.Evidence, Firewall: loaded.Firewall, Naming: p.Naming, Capabilities: p.Capabilities}},
			opts)
		fws[member.ClusterName()] = loaded.Firewall
		return inv, map[string]bootstrap.Platform{member.Name: p}, fws, err
	}
	inv, platforms, err := o.inventory(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, name := range inv.Clusters() {
		fws[name] = inv.Firewall(name)
	}
	return inv, platforms, fws, nil
}

// intakeOptions reads service and application names with the books of
// every platform in the fleet.
func intakeOptions(platforms map[string]bootstrap.Platform, fws map[string]*firemon.Firewall) intake.Options {
	books := make([]firemon.ServiceBook, 0, len(platforms))
	for _, p := range platforms {
		books = append(books, p.Services)
	}
	// Numeric ports and known services never consult application names.
	// A CSV batch shares this index: its designs only use known applications.
	applications := sync.OnceValue(func() map[string]bool {
		named := make(map[string]bool)
		for _, p := range platforms {
			for name := range p.Applications {
				named[strings.ToLower(name)] = true
			}
		}
		for _, fw := range fws {
			if fw == nil {
				continue
			}
			for _, r := range fw.Rules() {
				for _, a := range r.Spec().Applications() {
					named[strings.ToLower(a)] = true
				}
			}
		}
		return named
	})
	return intake.Options{ServiceBooks: books, IsApplication: func(name string) bool {
		if applications()[strings.ToLower(name)] {
			return true
		}
		for _, fw := range fws {
			if fw != nil && fw.KnowsApplication(name) {
				return true
			}
		}
		return false
	}}
}
