package firemon

import (
	"cmp"
	"fmt"
	"slices"
)

// ObjectKind classifies the named objects a configuration defines.
type ObjectKind uint8

// Object kinds.
const (
	ObjectKindUnset ObjectKind = iota
	ObjectKindAddress
	ObjectKindAddressGroup
	ObjectKindService
	ObjectKindServiceGroup
	ObjectKindSchedule
)

// String returns the kind name.
func (k ObjectKind) String() string {
	switch k {
	case ObjectKindUnset:
		return "unset"
	case ObjectKindAddress:
		return "address"
	case ObjectKindAddressGroup:
		return "address-group"
	case ObjectKindService:
		return "service"
	case ObjectKindServiceGroup:
		return "service-group"
	case ObjectKindSchedule:
		return "schedule"
	default:
		return "invalid"
	}
}

// Valid reports whether k is a declared ObjectKind value.
func (k ObjectKind) Valid() bool { return k <= ObjectKindSchedule }

// MarshalText implements encoding.TextMarshaler.
func (k ObjectKind) MarshalText() ([]byte, error) { return marshalEnum(k) }

// ObjectRef names one object of a kind.
type ObjectRef struct {
	Kind ObjectKind `json:"kind"`
	Name string     `json:"name"`
}

func (r ObjectRef) String() string { return r.Kind.String() + " " + r.Name }

// UseSite is the kind of construct that refers to an object.
type UseSite uint8

// Use sites.
const (
	UseSiteUnset UseSite = iota
	UseSiteRule
	UseSiteDynamicNAT
	UseSiteStaticNAT
	UseSitePolicyRoute
	UseSiteInterface
	UseSiteRoute
	UseSiteGroup
	// UseSiteQoS is a QoS pipe or rule, which the model does not evaluate
	// but which the device refuses to lose its objects to.
	UseSiteQoS
	// UseSiteOther is any other construct the parser saw a reference in,
	// such as a DoS rule.
	UseSiteOther
)

// String returns the site name.
func (s UseSite) String() string {
	switch s {
	case UseSiteUnset:
		return "unset"
	case UseSiteRule:
		return "rule"
	case UseSiteDynamicNAT:
		return "nat"
	case UseSiteStaticNAT:
		return "static-nat"
	case UseSitePolicyRoute:
		return "policy-route"
	case UseSiteInterface:
		return "interface"
	case UseSiteRoute:
		return "route"
	case UseSiteGroup:
		return "group"
	case UseSiteQoS:
		return "qos"
	case UseSiteOther:
		return "other"
	default:
		return "invalid"
	}
}

// Valid reports whether s is a declared UseSite value.
func (s UseSite) Valid() bool { return s <= UseSiteOther }

// MarshalText implements encoding.TextMarshaler.
func (s UseSite) MarshalText() ([]byte, error) { return marshalEnum(s) }

// ExternalUse is a reference to an object from a construct the model does
// not evaluate (QoS pipes, DoS rules). Parsers record them so that objects
// they use are not reported unused.
type ExternalUse struct {
	Site UseSite `json:"site"`
	ID   string  `json:"id"`
	// Kind tells the namespace: address (object or group), service (object
	// or group) or schedule; the group kinds are resolved by name.
	Kind ObjectKind `json:"kind"`
	Name string     `json:"name"`
}

// Use is one construct referring to an object.
type Use struct {
	Site UseSite `json:"site"`
	ID   string  `json:"id"`
}

// ObjectOperand is one named configuration operand before reference resolution.
// Role identifies the attribute that names it. Address and service operands
// can resolve to groups in their respective namespaces.
type ObjectOperand struct {
	ObjectRef
	Role string
}

// ObjectOperands returns the security rule's direct named operands.
func (r SecurityRuleSpec) ObjectOperands() []ObjectOperand {
	out := flowOperands(r.Source, r.Destination)
	out = appendNames(out, ObjectKindService, "service", r.Services...)
	return appendNames(out, ObjectKindSchedule, "schedule", r.Schedule)
}

// ObjectOperands returns the translation rule's direct named operands,
// including the addresses used on its translated sides.
func (n NATRuleSpec) ObjectOperands() []ObjectOperand {
	out := flowOperands(n.Source, n.Destination)
	out = appendAddresses(out, "translated-source", n.TranslatedSource.Addresses...)
	out = appendAddresses(out, "translated-destination", n.TranslatedDestination.Addresses...)
	out = appendNames(out, ObjectKindAddress, "interface-address", n.TranslatedSource.InterfaceAddressObject, n.TranslatedDestination.InterfaceAddressObject)
	return appendNames(out, ObjectKindService, "service", n.Services...)
}

// ObjectOperands returns the static mapping's real and mapped named operands.
func (m StaticMappingSpec) ObjectOperands() []ObjectOperand {
	return appendAddresses(appendAddresses(nil, "real", m.Real), "mapped", m.Mapped)
}

// ObjectOperands returns the forwarding policy entry's direct named operands.
func (p PolicyRoute) ObjectOperands() []ObjectOperand {
	return appendNames(flowOperands(p.Source, p.Destination), ObjectKindService, "service", p.Services...)
}

// ReferenceUse identifies the forwarding policy entry in the reference graph.
func (p PolicyRoute) ReferenceUse() Use { return Use{UseSitePolicyRoute, p.Policy + "/" + p.ID} }

// ObjectOperands returns the named addresses defining the interface.
func (i Interface) ObjectOperands() []ObjectOperand {
	return appendNames(nil, ObjectKindAddress, "interface-address", i.AddressObjects...)
}

// ObjectOperands returns the route's named destination and next-hop operands.
func (r Route) ObjectOperands() []ObjectOperand {
	return appendNames(nil, ObjectKindAddress, "route-address", r.Objects...)
}

// ObjectOperands returns the address group's direct named members.
func (g AddressGroup) ObjectOperands() []ObjectOperand {
	return appendNames(nil, ObjectKindAddress, "member", g.Members...)
}

// ObjectOperands returns the service group's direct named members.
func (g ServiceGroup) ObjectOperands() []ObjectOperand {
	return appendNames(nil, ObjectKindService, "member", g.Members...)
}

// ObjectOperands returns retained members of a native shared declaration.
func (d SharedDeclaration) ObjectOperands() []ObjectOperand {
	switch d.Kind {
	case ObjectKindAddressGroup:
		return appendNames(nil, ObjectKindAddress, "member", d.Members...)
	case ObjectKindServiceGroup:
		return appendNames(nil, ObjectKindService, "member", d.Members...)
	case ObjectKindUnset, ObjectKindAddress, ObjectKindService, ObjectKindSchedule:
	}
	return nil
}

// ObjectOperand returns the reference recorded for an external construct.
// The zero operand indicates no named object was recorded.
func (e ExternalUse) ObjectOperand() ObjectOperand {
	kind := namespace(e.Kind)
	if kind == ObjectKindUnset || e.Name == "" {
		return ObjectOperand{}
	}
	role := "reference"
	if kind == ObjectKindSchedule {
		role = "schedule"
	}
	return ObjectOperand{ObjectRef{kind, e.Name}, role}
}

func flowOperands(src, dst []AddressRef) []ObjectOperand {
	out := appendAddresses(nil, "source", src...)
	return appendAddresses(out, "destination", dst...)
}

func appendAddresses(out []ObjectOperand, role string, refs ...AddressRef) []ObjectOperand {
	for _, ref := range refs {
		if !ref.IsInline() && ref.Name != "" {
			out = append(out, ObjectOperand{ObjectRef{ObjectKindAddress, ref.Name}, role})
		}
	}
	return out
}

func appendNames(out []ObjectOperand, kind ObjectKind, role string, names ...string) []ObjectOperand {
	for _, name := range names {
		if name != "" {
			out = append(out, ObjectOperand{ObjectRef{kind, name}, role})
		}
	}
	return out
}

// References is the reference graph of a configuration: who uses each
// object, and which objects are live, that is reachable from a rule, NAT
// rule, policy route, interface, route or external construct through
// group membership. It is immutable.
type References struct {
	protected map[ObjectRef]string
	users     map[ObjectRef][]Use
	live      map[ObjectRef]bool
	all       []ObjectRef // declared, non-predefined objects in declaration order
}

// Users returns the constructs that refer to o directly, groups included.
func (r References) Users(o ObjectRef) []Use { return slices.Clone(r.users[o]) }

// Live reports whether o is reachable from a construct that is not an
// object: deleting it would change or break the configuration.
func (r References) Live(o ObjectRef) bool { return r.live[o] }

// Unused returns the declared, non-predefined objects that are not live,
// each after every unused group that contains it, so that deleting them in
// this order never removes an object something still refers to.
func (r References) Unused() []ObjectRef {
	unused := map[ObjectRef]bool{}
	for _, o := range r.all {
		if !r.live[o] {
			unused[o] = true
		}
	}
	var out []ObjectRef
	done := map[ObjectRef]bool{}
	var visit func(o ObjectRef)
	visit = func(o ObjectRef) {
		if done[o] {
			return
		}
		done[o] = true
		for _, u := range r.users[o] {
			if u.Site != UseSiteGroup {
				continue
			}
			for _, kind := range []ObjectKind{ObjectKindAddressGroup, ObjectKindServiceGroup} {
				if g := (ObjectRef{Kind: kind, Name: u.ID}); unused[g] && sameNamespace(g.Kind, o.Kind) {
					visit(g) // the group that contains o goes first
				}
			}
		}
		out = append(out, o)
	}
	for _, o := range r.all {
		if unused[o] {
			visit(o)
		}
	}
	return out
}

// sameNamespace reports whether two kinds share a name space: addresses
// with address groups, services with service groups.
func sameNamespace(a, b ObjectKind) bool {
	return namespace(a) == namespace(b)
}

func namespace(kind ObjectKind) ObjectKind {
	switch kind {
	case ObjectKindAddress, ObjectKindAddressGroup:
		return ObjectKindAddress
	case ObjectKindService, ObjectKindServiceGroup:
		return ObjectKindService
	case ObjectKindSchedule:
		return ObjectKindSchedule
	case ObjectKindUnset:
		return ObjectKindUnset
	default:
		return ObjectKindUnset
	}
}

// ReferencesOf returns the reference graph of a configuration without
// compiling it, for checks on configurations being changed.
func ReferencesOf(cfg *Config) References { return buildReferences(cfg) }

// References builds the reference graph on first use and shares it across
// subsequent callers of the same compiled configuration.
func (fw *Firewall) References() References {
	if fw.refs == nil {
		return References{}
	}
	return fw.refs()
}

// buildReferences resolves declarations and their direct and transitive uses.
func buildReferences(cfg *Config) References {
	b := refBuilder{cfg: cfg, r: References{users: map[ObjectRef][]Use{}, live: map[ObjectRef]bool{}}}
	b.index()
	b.roots()
	b.groups()
	b.propagate()
	b.protectObjects()
	return b.r
}

type refBuilder struct {
	cfg     *Config
	r       References
	kind    map[string]ObjectKind // address namespace
	svcKind map[string]ObjectKind // service namespace
	members map[ObjectRef][]ObjectRef
	seeds   []ObjectRef
}

func (b *refBuilder) index() {
	b.kind, b.svcKind = map[string]ObjectKind{}, map[string]ObjectKind{}
	declare := func(o ObjectRef, predefined bool) {
		if !predefined {
			b.r.all = append(b.r.all, o)
		}
	}
	for _, a := range b.cfg.Addresses {
		b.kind[a.Name] = ObjectKindAddress
		declare(ObjectRef{ObjectKindAddress, a.Name}, a.Predefined)
	}
	for _, g := range b.cfg.AddressGroups {
		b.kind[g.Name] = ObjectKindAddressGroup
		declare(ObjectRef{ObjectKindAddressGroup, g.Name}, g.Predefined)
	}
	for _, s := range b.cfg.Services {
		b.svcKind[s.Name] = ObjectKindService
		declare(ObjectRef{ObjectKindService, s.Name}, s.Predefined)
	}
	for _, g := range b.cfg.ServiceGroups {
		b.svcKind[g.Name] = ObjectKindServiceGroup
		declare(ObjectRef{ObjectKindServiceGroup, g.Name}, g.Predefined)
	}
	for _, s := range b.cfg.Schedules {
		declare(ObjectRef{ObjectKindSchedule, s.Name}, false)
	}
}

func (b *refBuilder) resolve(o ObjectRef) ObjectRef {
	switch o.Kind {
	case ObjectKindAddress, ObjectKindAddressGroup:
		o.Kind = cmp.Or(b.kind[o.Name], ObjectKindAddress)
	case ObjectKindService, ObjectKindServiceGroup:
		o.Kind = cmp.Or(b.svcKind[o.Name], ObjectKindService)
	case ObjectKindSchedule, ObjectKindUnset:
	}
	return o
}

// use records a root reference.
func (b *refBuilder) use(u Use, operands ...ObjectOperand) {
	for _, operand := range operands {
		if operand.Kind != ObjectKindUnset {
			o := b.resolve(operand.ObjectRef)
			b.r.users[o] = append(b.r.users[o], u)
			b.seeds = append(b.seeds, o)
		}
	}
}

func (b *refBuilder) roots() {
	cfg := b.cfg
	for _, r := range cfg.Rules {
		b.use(Use{UseSiteRule, r.ID}, r.ObjectOperands()...)
	}
	for _, n := range cfg.NATRules {
		b.use(Use{UseSiteDynamicNAT, n.ID}, n.ObjectOperands()...)
	}
	for _, m := range cfg.StaticMappings {
		b.use(Use{UseSiteStaticNAT, m.ID}, m.ObjectOperands()...)
	}
	for _, p := range cfg.PolicyRoutes {
		b.use(p.ReferenceUse(), p.ObjectOperands()...)
	}
	for _, i := range cfg.Interfaces {
		b.use(Use{UseSiteInterface, i.Name}, i.ObjectOperands()...)
	}
	for _, rt := range cfg.Routes {
		b.use(Use{UseSiteRoute, rt.Destination.String()}, rt.ObjectOperands()...)
	}
	for _, e := range cfg.ExternalUses {
		b.use(Use{e.Site, e.ID}, e.ObjectOperand())
	}
}

// groups records membership edges; a member is used by its group but is
// live only when the group is.
func (b *refBuilder) groups() {
	b.members = map[ObjectRef][]ObjectRef{}
	for _, g := range b.cfg.AddressGroups {
		b.group(ObjectRef{ObjectKindAddressGroup, g.Name}, g.ObjectOperands())
	}
	for _, g := range b.cfg.ServiceGroups {
		b.group(ObjectRef{ObjectKindServiceGroup, g.Name}, g.ObjectOperands())
	}
}

func (b *refBuilder) group(group ObjectRef, operands []ObjectOperand) {
	for _, operand := range operands {
		o := b.resolve(operand.ObjectRef)
		b.members[group] = append(b.members[group], o)
		b.r.users[o] = append(b.r.users[o], Use{UseSiteGroup, group.Name})
	}
}

// propagate marks everything reachable from the roots.
func (b *refBuilder) propagate() {
	stack := slices.Clone(b.seeds)
	for len(stack) > 0 {
		o := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if b.r.live[o] {
			continue
		}
		b.r.live[o] = true
		stack = append(stack, b.members[o]...)
	}
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *ObjectKind) UnmarshalText(text []byte) error {
	for v := ObjectKindUnset; v <= ObjectKindSchedule; v++ {
		if v.String() == string(text) {
			*k = v
			return nil
		}
	}
	return fmt.Errorf("firemon: unknown object kind %q", text)
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *UseSite) UnmarshalText(text []byte) error {
	for v := UseSiteUnset; v <= UseSiteOther; v++ {
		if v.String() == string(text) {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("firemon: unknown use site %q", text)
}
