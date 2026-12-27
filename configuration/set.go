// Package configuration archives and reopens physical firewall configurations
// together with the membership, topology and parser inputs used to assess them.
package configuration

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Archive shares NetOps evidence stores. Use NewArchive for managed storage.
// Standalone SDK callers may supply only CacheDir and Environment.
type Archive struct {
	CacheDir    string
	Paths       bootstrap.EnvironmentPaths
	Environment string
	Now         func() time.Time
}

// NewArchive binds publication, configuration and staging directories to the
// selected environment without retaining the inventory or credentials.
func NewArchive(profile bootstrap.Environment) Archive {
	return Archive{CacheDir: profile.CacheDir, Environment: profile.Name, Paths: profile.Paths}
}

func (a Archive) storage() bootstrap.StoragePaths {
	return (bootstrap.Environment{CacheDir: a.CacheDir, Paths: a.Paths}).Storage()
}

// Target binds one expected physical member to the declarations that apply to it.
type Target struct {
	topologyDeclared bool
	Device           device.Device
	Topology         yamlfile.Firewall
	// An empty TimeZone uses the declared device zone, with UTC as fallback.
	TimeZone             string
	PreferDeviceTimeZone bool
	Services             firemon.ServiceBook
}

// Scope contains expected identities, including members without usable evidence.
type Scope struct {
	Targets               []Target
	IgnoreOwnershipRoutes []netip.Prefix
	ExcludeRouteOwnership []netip.Prefix
}

// Gap identifies unavailable evidence. An empty Member applies to the whole set.
type Gap = inventory.CoverageGap

// Member keeps the verified raw evidence even when a parser cannot model it.
// Device, Digest, ObservedAt and TimeBasis belong to the archived bytes.
type Member struct {
	snapshot.Member

	verified  observationIdentity
	DeviceDNS []firemon.DeviceDNSRecord
	HAIssue   string
	DNSIssue  string

	// Views holds each parsed catalog namespace. A multi-system export can
	// expose object evidence while its single policy Config remains unavailable.
	Views []*firemon.Config
	// TopologyDeclared distinguishes an operator declaration from the roster identity.
	TopologyDeclared bool
	Topology         yamlfile.Firewall
	Raw              string
	Config           *firemon.Config
	Firewall         *firemon.Firewall
	Platform         platform.Platform
	Evidence         inventory.Evidence
}

// SnapshotSet is an independently opened historical analysis baseline. Inventory
// evaluates available primary members. Members also includes standbys and gaps.
// Treat the members of an archived set and their ordering as read-only.
type SnapshotSet struct {
	Skipped      []netip.Addr
	ID           string
	Environment  string
	Origin       string
	ModelVersion int
	ImportedAt   time.Time
	Members      []Member
	Gaps         []Gap
	Inventory    *inventory.Inventory
	Topology     yamlfile.File
	byHost       map[netip.Addr]int
}

// MemberByHost finds the first member with the observed management address.
// Archive binds the index once, before the set is shared with readers.
func (s *SnapshotSet) MemberByHost(host netip.Addr) (Member, bool) {
	host = host.Unmap()
	if s.byHost != nil {
		i, ok := s.byHost[host]
		if !ok || i >= len(s.Members) || s.Members[i].Device.Mgmt != host {
			return Member{}, false
		}
		return s.Members[i], true
	}
	// A caller can construct a set directly without binding archive evidence.
	for i := range s.Members {
		if s.Members[i].Device.Mgmt == host {
			return s.Members[i], true
		}
	}
	return Member{}, false
}

// UsesObservedRoles reports whether the snapshot was collected with HA role probes.
func (s *SnapshotSet) UsesObservedRoles() bool { return s.Origin == "collect" && s.ModelVersion >= 16 }

// Validate the snapshot identity before resolving any paths.
func (a Archive) check() error {
	if a.CacheDir == "" || a.Environment == "" {
		return errors.New("configuration: environment and cache directory required")
	}
	if a.Paths.Dir == "" {
		return nil // standalone SDK storage
	}
	// Recover the installation root from <home>/environments/<name> and
	// ask NetOps to revalidate the complete binding before touching a store.
	root := filepath.Dir(filepath.Dir(a.Paths.Dir))
	layout, err := bootstrap.ResolveLayout(bootstrap.Env{Environ: map[string]string{"GATEWORK_HOME": root}})
	if err != nil {
		return err
	}
	paths, err := layout.Environment(a.Environment)
	if err != nil || paths.Dir != a.Paths.Dir || paths.SharedCache() != a.CacheDir {
		return bootstrap.FieldError("environment")
	}
	return layout.CheckEnvironment(a.Environment)
}
func (a Archive) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a Archive) directory() string {
	return a.storage().Snapshots
}

// The embedded NetOps manifest uses the same schema as the shared evidence reader.
// Firemon includes the interpretation and exact model digests in its identity.
type manifest struct {
	snapshot.Manifest
	Interpretation *interpretation `json:"firemon,omitempty"`
}

type interpretation struct {
	ScopeDiscovered       bool           `json:"scope_discovered,omitempty"`
	Version               int            `json:"version"`
	ModelVersion          int            `json:"model_version"`
	Origin                string         `json:"origin"`
	IgnoreOwnershipRoutes []netip.Prefix `json:"ignore_ownership_routes,omitempty"`
	ExcludeRouteOwnership []netip.Prefix `json:"exclude_route_ownership,omitempty"`
	Members               []modelRef     `json:"members"`
}

type viewRef struct {
	VirtualSystem string `json:"virtual_system"`
	Digest        string `json:"sha256"`
}

type modelRef struct {
	DeviceDNS        *firemon.DeviceDNS      `json:"device_dns,omitempty"`
	HAIssue          string                  `json:"ha_issue,omitempty"`
	DNSIssue         string                  `json:"device_dns_issue,omitempty"`
	Views            []viewRef               `json:"views,omitempty"`
	TopologyDeclared bool                    `json:"topology_declared,omitempty"`
	DeviceID         string                  `json:"device_id"`
	Topology         yamlfile.Firewall       `json:"topology"`
	TimeZone         string                  `json:"timezone,omitempty"`
	TimeZoneFallback bool                    `json:"time_zone_fallback,omitempty"`
	Services         firemon.ServiceBook     `json:"service_overrides,omitempty"`
	Digest           string                  `json:"model_sha256,omitempty"`
	Fingerprint      string                  `json:"fingerprint,omitempty"`
	Issue            string                  `json:"issue,omitempty"`
	HA               inventory.HAObservation `json:"ha_observation,omitzero"`
}

func (s *SnapshotSet) inventory() error {
	// Missing members participate in selection before evidence is filtered.
	roster, err := s.Topology.Roster()
	if err != nil {
		return err
	}
	var fleet []inventory.Member
	var expected []inventory.Membership
	var selected yamlfile.File
	for _, m := range s.Members {
		f := m.Topology
		member := f.Membership()
		member.DeviceID, member.Host = m.Device.ID, m.Device.Mgmt.String()
		member.ObservedHA = m.Evidence.HA
		expected = append(expected, member)
		if m.Config == nil {
			continue
		}
		if !s.UsesObservedRoles() && !roster.PolicyCandidate(f.Name) {
			continue
		}
		selected.Firewalls = append(selected.Firewalls, f)
		fleet = append(fleet, inventory.Member{Name: f.Name, ID: m.Device.ID, Host: m.Device.Mgmt.String(), Cluster: f.Cluster, DeclaredRole: member.DeclaredRole,
			DeclaredOwnershipOnly: f.DeclaredOwnershipOnly, HA: m.Config.HAEnabled, Firewall: m.Firewall, DeviceDNS: m.DeviceDNS, Evidence: m.Evidence, Naming: m.Platform.Naming, Capabilities: m.Platform.Capabilities})
	}
	zones, err := selected.ZoneBindings()
	if err != nil {
		return err
	}
	gaps := s.Gaps
	if !s.UsesObservedRoles() {
		gaps = s.policyGaps(roster)
	}
	s.Inventory, err = inventory.New(fleet, inventory.Options{ExpectedMembers: expected, Zones: zones, CoverageGaps: gaps, SealedRoles: s.UsesObservedRoles(),
		IgnoreOwnershipRoutes: s.Topology.IgnoreOwnershipRoutes, ExcludeRouteOwnership: s.Topology.ExcludeRouteOwnership})
	return err
}

// A missing standby affects the archive roster. Policy is decided on its
// independently observed primary. A missing primary still leaves a policy gap.
func (s *SnapshotSet) policyGaps(roster *inventory.Roster) []Gap {
	available := make(map[string]bool)
	for _, m := range s.Members {
		if m.Topology.Active() && m.Firewall != nil {
			available[m.Topology.Membership().ClusterName()] = true
		}
	}
	nonPolicy := make(map[string]bool)
	for _, m := range s.Members {
		if !roster.PolicyCandidate(m.Topology.Name) && available[m.Topology.Membership().ClusterName()] {
			nonPolicy[m.Device.ID] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(s.Gaps), func(g Gap) bool { return nonPolicy[g.Member] })
}

func vendorOf(d device.Device) (firemon.Vendor, error) {
	for _, v := range platform.Vendors() {
		if v.PlatformKey() == d.Platform {
			return v, nil
		}
	}
	return firemon.VendorUnset, fmt.Errorf("configuration: %s has unsupported platform %q", d.ID, d.Platform)
}

// Location resolves an IANA parser zone. For Local it records the actual
// system zone so a fingerprint or schedule remains valid on another host.
func Location(name string) (*time.Location, error) {
	if name != "Local" {
		return time.LoadLocation(cmp.Or(name, "UTC"))
	}
	tz, defined := os.LookupEnv("TZ")
	if defined && tz == "" {
		return time.UTC, nil
	}
	if tz == "" {
		tz, _ = filepath.EvalSymlinks("/etc/localtime")
	}
	tz = strings.TrimPrefix(tz, ":")
	if _, zone, ok := strings.Cut(tz, "/zoneinfo/"); ok {
		tz = zone
	}
	if tz == "" || tz == "Local" || filepath.IsAbs(tz) {
		return nil, errors.New("configuration: cannot identify the local IANA time zone; specify a time zone")
	}
	return time.LoadLocation(tz)
}

func (s Scope) normalized() (Scope, error) {
	ds := make([]device.Device, len(s.Targets))
	s.Targets = slices.Clone(s.Targets)
	names := map[string]bool{}
	for i := range s.Targets {
		t := &s.Targets[i]
		t.Device = t.Device.Normalize()
		ds[i] = t.Device
		if _, err := vendorOf(t.Device); err != nil {
			return s, err
		}
		t.topologyDeclared = t.Topology.Name != "" || t.Topology.Host != "" || t.Topology.Cluster != "" || t.Topology.Role != "" || t.Topology.ProtectedZone != "" || len(t.Topology.Protected) > 0 || len(t.Topology.Zones) > 0 || t.Topology.DeclaredOwnershipOnly
		t.Topology.Name = cmp.Or(t.Topology.Name, t.Device.ID)
		if names[t.Topology.Name] {
			return s, fmt.Errorf("configuration: duplicate topology name %s", t.Topology.Name)
		}
		names[t.Topology.Name] = true
		if host := t.Topology.Host; host != "" {
			ip, err := netip.ParseAddr(host)
			if err != nil || ip.Unmap() != t.Device.Mgmt {
				return s, fmt.Errorf("configuration: %s topology host differs from member", t.Device.ID)
			}
		}
		t.Topology.Host = t.Device.Mgmt.String()
		if r := t.Topology.Membership().DeclaredRole; !r.Valid() {
			return s, fmt.Errorf("configuration: %s has invalid HA role %s", t.Device.ID, r)
		}
	}
	if _, report := device.New(ds); len(report.Rejected) != 0 {
		r := report.Rejected[0]
		return s, fmt.Errorf("configuration: member %s: %s", r.ID, r.Reason)
	}
	slices.SortFunc(s.Targets, func(a, b Target) int { return device.Compare(a.Device, b.Device) })
	return s, nil
}

func buildModel(ctx context.Context, m *Member, t Target) (modelRef, error) {
	ref := modelRef{TopologyDeclared: t.topologyDeclared, DeviceID: m.Device.ID, Topology: t.Topology, Services: t.Services}
	v, err := vendorOf(m.Device)
	if err != nil {
		return ref, err
	}
	observed, deviceZone := platform.IdentifyConfig(m.Raw)
	if observed.Valid() && v != observed {
		ref.Issue = "vendor_mismatch"
		return ref, nil
	}
	zone := t.TimeZone
	if zone == "" || t.PreferDeviceTimeZone {
		zone = cmp.Or(deviceZone, zone, "UTC")
		ref.TimeZoneFallback = zone == "UTC" && deviceZone == ""
	}
	loc, err := Location(zone)
	if err != nil {
		return ref, err
	}
	ref.TimeZone = loc.String()
	m.Platform, err = platform.For(v, platform.Options{Location: loc, Services: t.Services})
	if err != nil {
		return ref, err
	}
	m.Config, err = m.Platform.ParseContext(ctx, m.Raw)
	if err != nil {
		if ctx.Err() != nil {
			return ref, ctx.Err()
		}
		ref.Issue = "parse_failed"
		views, viewErr := m.Platform.ParseViewsContext(ctx, m.Raw)
		if viewErr != nil {
			return ref, ctx.Err()
		}
		if len(views) > 1 {
			for _, view := range views {
				view.TimeZoneFallback = ref.TimeZoneFallback
			}
			m.Views = views
			ref.Issue = "multiple_virtual_systems"
		}
		return ref, nil
	}
	m.Config.TimeZoneFallback = ref.TimeZoneFallback
	m.Firewall, err = firemon.Compile(m.Config)
	if err != nil {
		m.Config = nil
		ref.Issue = "compile_failed"
		return ref, ctx.Err()
	}
	m.Views = []*firemon.Config{m.Config}
	ref.Fingerprint = m.Firewall.Fingerprint()
	return ref, ctx.Err()
}

var numberedMember = regexp.MustCompile(`^(.+?)-?FW0*\d+$`)

// HAClusterName returns the naming convention's cluster candidate. An inference
// requires at least two matching members whose parsed configurations enable HA.
func HAClusterName(name, host string) string {
	short := strings.TrimSuffix(name, "-"+host)
	if match := numberedMember.FindStringSubmatch(short); match != nil {
		return match[1]
	}
	return ""
}

func (b *importBatch) inferClusters() {
	peers := map[string][]int{}
	for i, m := range b.set.Members {
		if m.TopologyDeclared || m.Config == nil || !m.Config.HAEnabled {
			continue
		}
		if c := HAClusterName(m.Topology.Name, m.Device.Mgmt.String()); c != "" {
			peers[c] = append(peers[c], i)
		}
	}
	for name, group := range peers {
		if len(group) < 2 {
			continue
		}
		for _, i := range group {
			b.set.Members[i].Topology.Cluster = name
			b.set.Topology.Firewalls[i].Cluster = name
			b.manifest.Interpretation.Members[i].Topology.Cluster = name
		}
	}
}
