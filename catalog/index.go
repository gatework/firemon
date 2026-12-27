// Package catalog indexes native firewall objects and the direct references
// between them in a fixed set of configurations. Its queries perform no I/O.
package catalog

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Kind identifies the type of the native declaration.
type Kind string

// Object kinds. No-NAT exemptions and unreadable translations remain distinct
// from rules that actually rewrite addresses.
const (
	KindAddress      Kind = "address"
	KindAddressGroup Kind = "address-group"
	KindService      Kind = "service"
	KindServiceGroup Kind = "service-group"
	KindInterface    Kind = "interface"
	KindRoute        Kind = "route"
	KindPolicyRoute  Kind = "policy-route"
	KindZone         Kind = "zone"
	KindSecurityRule Kind = "security-rule"
	KindExternal     Kind = "external"
	KindSchedule     Kind = "schedule"
	KindStaticNAT    Kind = "static-nat"
	KindDynamicNAT   Kind = "dynamic-nat"
	KindNATExemption Kind = "nat-exemption"
	KindUnknownNAT   Kind = "unknown-nat"
)

// Valid reports whether k is a supported native object type.
func (k Kind) Valid() bool {
	switch k {
	case KindAddress, KindAddressGroup, KindService, KindServiceGroup, KindInterface, KindRoute, KindPolicyRoute, KindZone,
		KindSecurityRule, KindExternal, KindSchedule, KindStaticNAT, KindDynamicNAT, KindNATExemption, KindUnknownNAT:
		return true
	}
	return false
}

// Scope identifies the namespace within a configuration export.
type Scope string

// Native object namespaces.
const (
	ScopeLocal   Scope = "local"
	ScopeShared  Scope = "shared"
	ScopeDevice  Scope = "device"
	ScopeBuiltin Scope = "builtin"
)

// ID identifies one native object in one device view. Name is the native ID
// for a rule. Path distinguishes unnamed equal-cost routes and forwarding policies.
type ID struct {
	DeviceID      string `json:"device_id"`
	View          string `json:"view,omitempty"`
	VirtualSystem string `json:"virtual_system,omitempty"`
	Scope         Scope  `json:"scope"`
	Kind          Kind   `json:"kind"`
	Name          string `json:"name"`
	Table         string `json:"table,omitempty"`
	VirtualRouter string `json:"virtual_router,omitempty"`
	Path          string `json:"path,omitempty"`
}

func compareID(a, b ID) int {
	return cmp.Or(cmp.Compare(a.DeviceID, b.DeviceID), cmp.Compare(a.View, b.View), cmp.Compare(a.VirtualSystem, b.VirtualSystem),
		cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.VirtualRouter, b.VirtualRouter), cmp.Compare(a.Table, b.Table),
		cmp.Compare(a.Name, b.Name), cmp.Compare(a.Path, b.Path))
}

// Origin states what supports the object definition.
type Origin string

// Evidence sources for object declarations.
const (
	OriginDeclared Origin = "declared"
	OriginBuiltin  Origin = "builtin"
	OriginInferred Origin = "inferred"
	OriginUnknown  Origin = "unknown"
)

// Source identifies a source of evidence. Lines preserve the device text.
// Reason identifies the basis for built-in, inferred and unavailable evidence.
type Source struct {
	Origin Origin   `json:"origin"`
	Lines  []string `json:"lines,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// NAT describes each side of one native NAT entry. A single entry can express
// both translations and can also supply an implicit reverse static mapping.
type NAT struct {
	Source         string `json:"source,omitempty"`
	Destination    string `json:"destination,omitempty"`
	TranslatedPort uint16 `json:"translated_port,omitempty"`
	Bidirectional  bool   `json:"bidirectional,omitempty"`
}

// Object describes one declaration. RuleNumber is its one-based position in
// its native table. Shadowed is true for shared declarations hidden locally.
type Object struct {
	Tags          []string `json:"tags,omitempty"`
	Group         string   `json:"group,omitempty"`
	ID            ID       `json:"id"`
	DisplayName   string   `json:"display_name,omitempty"`
	Description   string   `json:"description,omitempty"`
	Source        Source   `json:"source"`
	Values        []string `json:"values,omitempty"`
	Shadowed      bool     `json:"shadowed,omitempty"`
	Builtin       bool     `json:"builtin,omitempty"`
	Disabled      bool     `json:"disabled,omitempty"`
	RuleNumber    int      `json:"rule_number,omitempty"`
	NAT           *NAT     `json:"nat,omitempty"`
	ObservationID string   `json:"observation_id,omitempty"`
	addr          traffic.AddressSet
	svc           traffic.ServiceSet
}

func (o Object) clone() Object {
	o.Values = slices.Clone(o.Values)
	o.Tags = slices.Clone(o.Tags)
	o.Source.Lines = slices.Clone(o.Source.Lines)
	if o.NAT != nil {
		detail := *o.NAT
		o.NAT = &detail
	}
	return o
}

// Configuration binds a parsed member of a fixed collection to its physical
// device and view. ObservationID, when supplied, travels with each object.
type Configuration struct {
	DeviceID      string
	View          string
	ObservationID string
	Config        *firemon.Config
}

// CompiledConfiguration binds a compiled configuration to its device and view.
// The model supplies both the declarations and the exact compiled object sets.
type CompiledConfiguration struct {
	DeviceID      string
	View          string
	ObservationID string
	Firewall      *firemon.Firewall
}

// Reference is one direct named operand. Role identifies the attribute that
// names the target. An unresolved operand retains its spelling and namespace.
type Reference struct {
	From     ID     `json:"from"`
	To       ID     `json:"to"`
	Role     string `json:"role"`
	Resolved bool   `json:"resolved"`
}

// Filter restricts a query to the supplied fields. Name is exact. Text is a
// case-insensitive substring of the name, display name, description, group, tags or values.
// Offset starts at zero. Limit defaults to 50 and is bounded at 500.
type Filter struct {
	DeviceID      string
	View          string
	VirtualSystem string
	Scope         Scope
	Kind          Kind
	Name          string
	Text          string
	Table         string
	VirtualRouter string
	Origin        Origin
	Offset        int
	Limit         int
	// Address and Service match overlap with the compiled sets of objects
	// and groups. Address also matches interface prefixes and route networks.
	Address traffic.AddressSet
	Service traffic.ServiceSet
}

// Page is a stable slice of the matches. A positive NextOffset requests the next page.
type Page struct {
	Objects    []Object `json:"objects"`
	Total      int      `json:"total"`
	NextOffset int      `json:"next_offset,omitempty"`
}

// Index holds an immutable projection and its direct reference graph.
type Index struct {
	objects map[ID]Object
	order   []ID
	out     map[ID][]Reference
	in      map[ID][]Reference
}

// New indexes the supplied configurations. Duplicate device/view/virtual system
// inputs and ambiguous native identities fail explicitly.
func New(configs ...Configuration) (*Index, error) {
	return NewWithCompiled(configs)
}

// NewWithCompiled indexes parsed and already compiled configurations together.
// It reuses compiled object sets and rule positioning without recompiling.
func NewWithCompiled(configs []Configuration, compiled ...CompiledConfiguration) (*Index, error) {
	idx := &Index{objects: make(map[ID]Object), out: make(map[ID][]Reference), in: make(map[ID][]Reference)}
	type member struct{ device, view, vsys string }
	seen := make(map[member]bool, len(configs)+len(compiled))
	add := func(deviceID, view, observation string, cfg *firemon.Config, fw *firemon.Firewall) error {
		if strings.TrimSpace(deviceID) == "" || cfg == nil {
			return fmt.Errorf("catalog: device identity and configuration required")
		}
		vsys := cfg.VirtualSystem
		if d := cfg.Declarations; d != nil {
			vsys = cmp.Or(d.VirtualSystem, vsys)
		}
		key := member{deviceID, view, vsys}
		if seen[key] {
			return fmt.Errorf("catalog: repeated device %q view %q virtual system %q", key.device, key.view, key.vsys)
		}
		seen[key] = true
		if fw == nil {
			var err error
			fw, err = firemon.Compile(cfg)
			if err != nil {
				return fmt.Errorf("catalog: device %q view %q: %w", deviceID, view, err)
			}
		}
		b := builder{index: idx, cfg: cfg, firewall: fw, base: ID{DeviceID: deviceID, View: view, VirtualSystem: vsys, Scope: ScopeLocal},
			observation: observation, shared: map[firemon.ObjectRef]bool{}, names: map[symbol][]ID{}}
		return b.build()
	}
	for _, input := range configs {
		if err := add(input.DeviceID, input.View, input.ObservationID, input.Config, nil); err != nil {
			return nil, err
		}
	}
	for _, input := range compiled {
		fw := input.Firewall
		if fw == nil || fw.Fingerprint() == "" {
			return nil, fmt.Errorf("catalog: device %q requires a compiled configuration", input.DeviceID)
		}
		if err := add(input.DeviceID, input.View, input.ObservationID, fw.Config(), fw); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(idx.order, compareID)
	for _, refs := range idx.in {
		slices.SortFunc(refs, func(a, b Reference) int { return cmp.Or(compareID(a.From, b.From), cmp.Compare(a.Role, b.Role)) })
	}
	return idx, nil
}

// Find returns the requested page in deterministic native identity order.
func (i *Index) Find(f Filter) Page {
	page := Page{Objects: []Object{}}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	offset := max(0, f.Offset)
	needle := strings.ToLower(f.Text)
	for _, id := range i.order {
		o := i.objects[id]
		if !f.matches(o, needle) {
			continue
		}
		if page.Total >= offset && len(page.Objects) < limit {
			page.Objects = append(page.Objects, o.clone())
		}
		page.Total++
	}
	if page.Total > offset && page.Total-offset > len(page.Objects) {
		page.NextOffset = offset + len(page.Objects)
	}
	return page
}

func (f Filter) matches(o Object, needle string) bool {
	id := o.ID
	if f.DeviceID != "" && f.DeviceID != id.DeviceID || f.View != "" && f.View != id.View ||
		f.VirtualSystem != "" && f.VirtualSystem != id.VirtualSystem || f.Scope != "" && f.Scope != id.Scope ||
		f.Kind != "" && f.Kind != id.Kind || f.Name != "" && f.Name != id.Name ||
		f.Table != "" && f.Table != id.Table || f.VirtualRouter != "" && f.VirtualRouter != id.VirtualRouter {
		return false
	}
	if f.Origin != "" && f.Origin != o.Source.Origin || needle != "" && !o.contains(needle) ||
		!f.Address.IsEmpty() && !f.Address.Overlaps(o.addr) || !f.Service.IsEmpty() && !f.Service.Overlaps(o.svc) {
		return false
	}
	return true
}

func (o Object) contains(needle string) bool {
	match := func(s string) bool { return strings.Contains(strings.ToLower(s), needle) }
	return match(o.ID.Name) || match(o.DisplayName) || match(o.Description) || match(o.Group) || slices.ContainsFunc(o.Tags, match) || slices.ContainsFunc(o.Values, match)
}

// Lookup returns an independent copy of the object with exactly this identity.
func (i *Index) Lookup(id ID) (Object, bool) {
	o, ok := i.objects[id]
	return o.clone(), ok
}

// References returns the direct operands of id, including unresolved names.
func (i *Index) References(id ID) []Reference { return slices.Clone(i.out[id]) }

// ReferencedBy returns the direct users of the given identity.
func (i *Index) ReferencedBy(id ID) []Reference { return slices.Clone(i.in[id]) }

// Expansion lists a group's distinct named leaf objects and any edges that
// prevent complete expansion. Inline addresses remain values of their owner.
type Expansion struct {
	Group      ID          `json:"group"`
	Members    []ID        `json:"members"`
	Unresolved []Reference `json:"unresolved,omitempty"`
	Cycles     []Reference `json:"cycles,omitempty"`
}

// ExpandMembers follows member references in the effective namespace of each
// declaration. A missing object or an object outside the two group kinds has no expansion.
func (i *Index) ExpandMembers(group ID) (Expansion, bool) {
	if _, ok := i.objects[group]; !ok || group.Kind != KindAddressGroup && group.Kind != KindServiceGroup {
		return Expansion{}, false
	}
	out := Expansion{Group: group, Members: []ID{}}
	seen, visiting := make(map[ID]bool), make(map[ID]bool)
	var visit func(ID)
	visit = func(id ID) {
		seen[id], visiting[id] = true, true
		for _, edge := range i.out[id] {
			if edge.Role != "member" {
				continue
			}
			switch {
			case !edge.Resolved:
				out.Unresolved = append(out.Unresolved, edge)
			case visiting[edge.To]:
				out.Cycles = append(out.Cycles, edge)
			case seen[edge.To]:
				continue
			case edge.To.Kind == KindAddressGroup || edge.To.Kind == KindServiceGroup:
				visit(edge.To)
			default:
				seen[edge.To] = true
				out.Members = append(out.Members, edge.To)
			}
		}
		delete(visiting, id)
	}
	visit(group)
	slices.SortFunc(out.Members, compareID)
	return out, true
}
