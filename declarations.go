package firemon

import (
	"slices"
	"strconv"
	"strings"
)

// Declarations retains native namespace evidence alongside the effective model.
// A single policy export may inherit shared objects and override others locally.
type Declarations struct {
	// Unrestorable identifies effective objects whose native attributes could
	// not be reproduced by the vendor. They remain available for inspection.
	Unrestorable  []ObjectRef         `json:"unrestorable,omitempty"`
	VirtualSystem string              `json:"virtual_system,omitempty"`
	Shared        []SharedDeclaration `json:"shared,omitempty"`
}

// SharedDeclaration identifies an inherited or shadowed native definition.
// Effective definitions use Config's regular object lists and Source. Shadowed
// definitions retain their own source and group members for reference queries.
type SharedDeclaration struct {
	ObjectRef
	Tags           []string       `json:"tags,omitempty"`
	Shadowed       bool           `json:"shadowed,omitempty"`
	Lines          []string       `json:"lines,omitempty"`
	Members        []string       `json:"members,omitempty"`
	Description    string         `json:"description,omitempty"`
	Values         []string       `json:"values,omitempty"`
	AddressEntries []AddressEntry `json:"address_entries,omitempty"`
	ServiceEntries []ServiceEntry `json:"service_entries,omitempty"`
}

func (d *Declarations) clone() *Declarations {
	if d == nil {
		return nil
	}
	out := *d
	out.Unrestorable = slices.Clone(d.Unrestorable)
	out.Shared = cloneEach(d.Shared, func(s SharedDeclaration) SharedDeclaration {
		s.Tags = slices.Clone(s.Tags)
		s.Lines = slices.Clone(s.Lines)
		s.Members = slices.Clone(s.Members)
		s.Values = slices.Clone(s.Values)
		s.AddressEntries = slices.Clone(s.AddressEntries)
		s.ServiceEntries = slices.Clone(s.ServiceEntries)
		return s
	})
	return &out
}

// Captured network declarations and bindings in Config.Source.
const (
	SourceZone             = "zone"
	SourceInterface        = "interface"
	SourceInterfaceBinding = "interface-binding"
	SourceRoute            = "route"
)

// RouteSourceName distinguishes native route tables and equal-cost paths.
// Named routes retain their identity when their forwarding attributes change.
func RouteSourceName(r Route) string {
	family := "ipv4"
	if r.Destination.Addr().Is6() {
		family = "ipv6"
	}
	fields := []string{r.VirtualRouter, family, r.Name}
	if r.Name == "" {
		fields = append(fields, r.Destination.String(), r.NextHop.String(), r.Interface,
			r.NextVirtualRouter, strconv.FormatUint(uint64(r.Distance), 10),
			strconv.FormatUint(uint64(r.Metric), 10), strconv.FormatBool(r.Discard))
	}
	for i := range fields {
		fields[i] = strconv.Quote(fields[i])
	}
	return strings.Join(fields, "/")
}

// NATSource returns the original device statements of one native NAT entry.
func (c *Config) NATSource(vr string, side NATKind, id string) []string {
	return slices.Clone(c.Source[SourceKey(SourceNAT, c.natSourceName(vr, side, id))])
}
