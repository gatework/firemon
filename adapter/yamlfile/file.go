package yamlfile

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/firemon/inventory"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// Firewall is one inventory entry.
type Firewall struct {
	Name string `yaml:"name"`
	// Host is the management address, shown with the name in reports.
	Host    string `yaml:"host,omitempty"`
	Cluster string `yaml:"cluster,omitempty"`
	// Role is active or backup within the cluster; the active member is
	// evaluated and planned on.
	Role                  string `yaml:"role,omitempty"`
	DeclaredOwnershipOnly bool   `yaml:"declared_ownership_only,omitempty"`
	// ProtectedZone is the zone behind which the protected networks sit,
	// for the entries of Protected that name no zone of their own.
	ProtectedZone string      `yaml:"protected_zone,omitempty"`
	Protected     []Protected `yaml:"protected,omitempty"`
	// Zones bind networks to the firewall's zones: protected zones are the
	// networks the firewall protects; the others tell where the far end of
	// a request is (for example untrust 0.0.0.0/0).
	Zones []Zone `yaml:"zones,omitempty"`
}

// Zone binds networks to one zone of a firewall.
type Zone struct {
	ForProtectedZone string   `yaml:"for_protected_zone,omitempty"`
	VirtualRouter    string   `yaml:"virtual_router,omitempty"`
	Zone             string   `yaml:"zone"`
	Protected        bool     `yaml:"protected,omitempty"`
	Networks         []string `yaml:"networks"`
	Exclude          []string `yaml:"exclude,omitempty"`
	ExcludePeers     []string `yaml:"exclude_peers,omitempty"`
	PeerNetworks     []string `yaml:"peer_networks,omitempty"`
}

// Membership returns the device identity used for HA selection.
func (fw Firewall) Membership() inventory.Membership {
	return inventory.Membership{Name: fw.Name, Cluster: fw.Cluster, DeclaredRole: inventory.MemberRole(fw.Role)}
}

// Active reports whether the topology declares this member active.
func (fw Firewall) Active() bool { return fw.Membership().DeclaredRole == inventory.RoleActive }

// Protected is one group of protected networks behind a zone.
type Protected struct {
	VirtualRouter string   `yaml:"virtual_router,omitempty"`
	Zone          string   `yaml:"zone,omitempty"`
	Networks      []string `yaml:"networks"`
	Exclude       []string `yaml:"exclude,omitempty"`
	ExcludePeers  []string `yaml:"exclude_peers,omitempty"`
}

// File is a decoded inventory file.
type File struct {
	IgnoreOwnershipRoutes []netip.Prefix `yaml:"ignore_ownership_routes,omitempty"`
	ExcludeRouteOwnership []netip.Prefix `yaml:"exclude_route_ownership,omitempty"`
	Firewalls             []Firewall     `yaml:"firewalls"`
	CloudTargets          []cloud.Target `yaml:"cloud_targets,omitempty"`
}

// Roster resolves HA membership without requiring a collected configuration.
func (f *File) Roster() (*inventory.Roster, error) {
	members := make([]inventory.Membership, len(f.Firewalls))
	for i, fw := range f.Firewalls {
		members[i] = fw.Membership()
	}
	return inventory.NewRoster(members)
}

// Load reads and validates an inventory file. Unknown keys are errors, so
// typos do not silently drop protected networks.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("yamlfile: %w", err)
	}
	f, topologyErr := Parse(raw)
	if topologyErr == nil {
		return f, nil
	}
	// A settings path can also serve as --topology (e.g. generated health commands).
	settings, err := ParseSettings(raw)
	if err != nil || !settings.HasTopology() {
		return nil, topologyErr
	}
	return &settings.File, nil
}

// Parse decodes and validates inventory YAML.
func Parse(raw []byte) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("yamlfile: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("yamlfile: topology must contain a single YAML document")
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Protections implements the protected-network source.
func (f *File) Protections(context.Context) ([]inventory.Protection, error) {
	var out []inventory.Protection
	for _, fw := range f.Firewalls {
		ps, err := fw.protections()
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return out, nil
}

// ZoneBindings returns every firewall's zone bindings: its zones, and its
// protected networks (the older form) as protected zones.
func (f *File) ZoneBindings() ([]inventory.ZoneBinding, error) {
	var out []inventory.ZoneBinding
	for _, fw := range f.Firewalls {
		bs, err := fw.bindings()
		if err != nil {
			return nil, err
		}
		out = append(out, bs...)
	}
	return out, nil
}

func (f *File) validate() error {
	seen := map[string]bool{}
	for _, fw := range f.Firewalls {
		if fw.Name == "" {
			return errors.New("yamlfile: firewall without name")
		}
		if seen[fw.Name] {
			return fmt.Errorf("yamlfile: firewall %q listed twice", fw.Name)
		}
		seen[fw.Name] = true
		if !fw.Membership().DeclaredRole.Valid() {
			return fmt.Errorf("yamlfile: firewall %q: role %q: use active or backup", fw.Name, fw.Role)
		}
		if _, err := fw.bindings(); err != nil {
			return err
		}
	}
	scopes := map[cloud.Target]string{}
	for _, target := range f.CloudTargets {
		if err := target.Validate(); err != nil {
			return fmt.Errorf("yamlfile: cloud_targets: %w", err)
		}
		if seen[target.ID] {
			return fmt.Errorf("yamlfile: duplicate firewall or cloud target %q", target.ID)
		}
		scope := target
		scope.ID = ""
		if scope.Boundary == "vpc" && scope.Direction == "both" {
			scope.Direction = ""
		}
		if other, ok := scopes[scope]; ok {
			return fmt.Errorf("yamlfile: %q and %q refer to the same cloud policy table", other, target.ID)
		}
		scopes[scope] = target.ID
		seen[target.ID] = true
	}
	return nil
}

func (fw Firewall) bindings() ([]inventory.ZoneBinding, error) {
	ps, err := fw.protections()
	if err != nil {
		return nil, err
	}
	out := make([]inventory.ZoneBinding, 0, len(ps)+len(fw.Zones))
	for _, p := range ps {
		out = append(out, inventory.ZoneBinding{Firewall: p.Firewall, VirtualRouter: p.VirtualRouter, Zone: p.Zone, Networks: p.Networks, Exclude: p.Exclude, ExcludePeers: p.ExcludePeers, Protected: true})
	}
	for _, z := range fw.Zones {
		if z.ForProtectedZone != "" && (z.Protected || len(z.Exclude) == 0) {
			return nil, fmt.Errorf("yamlfile: firewall %q: for_protected_zone requires an external exclusion", fw.Name)
		}
		// A routed exclusion scopes peer addresses without forcing an egress zone.
		if z.Zone == "" && (z.Protected || len(z.Networks) == 0 || len(z.Exclude) == 0 || len(z.ExcludePeers) != 0) {
			return nil, fmt.Errorf("yamlfile: firewall %q: a zone binding needs a zone, except for an unprotected networks/exclude entry", fw.Name)
		}
		nets, err := prefixes(fw.Name, z.Networks)
		if err != nil {
			return nil, err
		}
		excl, err := prefixes(fw.Name, z.Exclude)
		if err != nil {
			return nil, err
		}
		peers, err := prefixes(fw.Name, z.ExcludePeers)
		if err != nil {
			return nil, err
		}
		binding := inventory.ZoneBinding{Firewall: fw.Name, VirtualRouter: z.VirtualRouter, Zone: z.Zone, ForProtectedZone: z.ForProtectedZone, Networks: nets, ExcludePeers: peers, Exclude: excl, Protected: z.Protected}
		if z.PeerNetworks != nil {
			if !z.Protected || len(z.PeerNetworks) == 0 {
				return nil, fmt.Errorf("yamlfile: firewall %q: peer_networks requires a protected zone and at least one prefix", fw.Name)
			}
			allowed, err := prefixes(fw.Name, z.PeerNetworks)
			if err != nil {
				return nil, err
			}
			binding.LimitPeersTo(allowed)
		}
		out = append(out, binding)
	}
	return out, nil
}

func (fw Firewall) protections() ([]inventory.Protection, error) {
	var out []inventory.Protection
	for _, p := range fw.Protected {
		nets, err := prefixes(fw.Name, p.Networks)
		if err != nil {
			return nil, err
		}
		excl, err := prefixes(fw.Name, p.Exclude)
		if err != nil {
			return nil, err
		}
		peers, err := prefixes(fw.Name, p.ExcludePeers)
		if err != nil {
			return nil, err
		}
		out = append(out, inventory.Protection{Firewall: fw.Name, VirtualRouter: p.VirtualRouter, Zone: cmp.Or(p.Zone, fw.ProtectedZone), Networks: nets, ExcludePeers: peers, Exclude: excl})
	}
	return out, nil
}

// prefixes parses prefixes and bare addresses.
func prefixes(owner string, values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("yamlfile: firewall %q: invalid network %q", owner, v)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
