package catalog

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

type symbol struct {
	scope Scope
	kind  Kind
	name  string
}

type operand struct {
	from       ID
	kind       Kind
	role, name string
}

type builder struct {
	index       *Index
	cfg         *firemon.Config
	firewall    *firemon.Firewall
	base        ID
	observation string
	shared      map[firemon.ObjectRef]bool
	names       map[symbol][]ID
	operands    []operand
	err         error
}

func (b *builder) build() error {
	if d := b.cfg.Declarations; d != nil {
		for _, s := range d.Shared {
			if !s.Shadowed {
				b.shared[s.ObjectRef] = true
				continue
			}
			id := b.id(Kind(s.Kind.String()), s.Name)
			id.Scope = ScopeShared
			o := Object{ID: id, Source: evidence(s.Lines, false), Shadowed: true, Description: s.Description, Values: slices.Concat(s.Values, s.Members)}
			for _, e := range s.AddressEntries {
				if set, ok := e.Set(); ok {
					o.addr = o.addr.Union(set)
				}
			}
			for _, e := range s.ServiceEntries {
				o.svc = o.svc.Union(e.Set())
			}
			b.add(o)
			b.members(id, s.Members)
		}
	}
	b.objects()
	b.network()
	if err := b.policies(); err != nil {
		return err
	}
	if b.err != nil {
		return b.err
	}
	b.resolve()
	b.shadowedGroups()
	return nil
}

func (b *builder) id(kind Kind, name string) ID {
	id := b.base
	id.Kind, id.Name = kind, name
	return id
}

func evidence(lines []string, builtin bool) Source {
	switch {
	case len(lines) > 0:
		return Source{Origin: OriginDeclared, Lines: lines}
	case builtin:
		return Source{Origin: OriginBuiltin, Reason: "vendor predefined object or effective service book"}
	default:
		return Source{Origin: OriginUnknown, Reason: "native declaration was not recorded"}
	}
}

func (b *builder) named(kind firemon.ObjectKind, name, description string, builtin bool, values []string) Object {
	id := b.id(Kind(kind.String()), name)
	if b.shared[firemon.ObjectRef{Kind: kind, Name: name}] {
		id.Scope = ScopeShared
	}
	lines := b.cfg.Source[firemon.SourceKey(kind.String(), name)]
	if len(lines) == 0 && kind == firemon.ObjectKindAddressGroup {
		lines = b.cfg.Source[firemon.SourceKey(firemon.SourceAddress, name)]
	}
	if builtin && len(lines) == 0 {
		id.Scope = ScopeBuiltin
	}
	o := Object{ID: id, Description: description, Source: evidence(lines, builtin), Builtin: builtin, Values: values}
	switch kind {
	case firemon.ObjectKindUnset, firemon.ObjectKindSchedule:
	case firemon.ObjectKindAddress, firemon.ObjectKindAddressGroup:
		if set, exact := b.firewall.Address(name); exact {
			o.addr = set
		}
	case firemon.ObjectKindService, firemon.ObjectKindServiceGroup:
		if set, exact := b.firewall.Service(name); exact {
			o.svc = set
		}
	}
	return o
}

func (b *builder) add(o Object) {
	if b.err != nil {
		return
	}
	if o.ID.Name == "" {
		b.err = fmt.Errorf("catalog: %s on device %q has no native identity", o.ID.Kind, o.ID.DeviceID)
		return
	}
	if _, ok := b.index.objects[o.ID]; ok {
		b.err = fmt.Errorf("catalog: duplicate native object %+v", o.ID)
		return
	}
	o.ObservationID = b.observation
	b.index.objects[o.ID] = o.clone()
	b.index.order = append(b.index.order, o.ID)
	key := symbol{o.ID.Scope, namespace(o.ID.Kind), o.ID.Name}
	b.names[key] = append(b.names[key], o.ID)
}

func namespace(k Kind) Kind {
	if k == KindAddressGroup {
		return KindAddress
	}
	if k == KindServiceGroup {
		return KindService
	}
	return k
}

func (b *builder) objects() {
	c := b.cfg
	for _, a := range c.Addresses {
		b.add(b.named(firemon.ObjectKindAddress, a.Name, a.Description, a.Predefined, addressValues(a.Entries, a.Invalid)))
	}
	for _, g := range c.AddressGroups {
		values := slices.Concat(addressValues(g.Entries, g.Invalid), g.Members)
		if g.Filter != "" {
			values = append(values, g.Filter)
		}
		o := b.named(firemon.ObjectKindAddressGroup, g.Name, g.Description, g.Predefined, values)
		b.add(o)
		b.members(o.ID, g.Members)
	}
	for _, s := range c.Services {
		values := make([]string, 0, len(s.Entries)+len(s.Invalid))
		for _, e := range s.Entries {
			values = append(values, e.String())
		}
		b.add(b.named(firemon.ObjectKindService, s.Name, s.Description, s.Predefined, append(values, s.Invalid...)))
	}
	for _, g := range c.ServiceGroups {
		o := b.named(firemon.ObjectKindServiceGroup, g.Name, g.Description, g.Predefined, g.Members)
		b.add(o)
		b.members(o.ID, g.Members)
	}
	for _, s := range c.Schedules {
		o := b.named(firemon.ObjectKindSchedule, s.Name, s.Description, false, nil)
		if s.Unsupported != "" {
			o.Values = []string{s.Unsupported}
		}
		b.add(o)
	}
}

func addressValues(entries []firemon.AddressEntry, invalid []string) []string {
	out := make([]string, 0, len(entries)+len(invalid))
	for _, e := range entries {
		if e.Kind != firemon.AddressKindUnset {
			out = append(out, e.String())
		}
	}
	return append(out, invalid...)
}

func (b *builder) members(from ID, names []string) {
	if from.Kind == KindAddressGroup || from.Kind == KindServiceGroup {
		b.use(from, namespace(from.Kind), "member", names...)
	}
}

func (b *builder) use(from ID, kind Kind, role string, names ...string) {
	for _, name := range names {
		if name != "" {
			b.operands = append(b.operands, operand{from: from, kind: kind, role: role, name: name})
		}
	}
}

func (b *builder) addresses(from ID, role string, refs []firemon.AddressRef) {
	for _, a := range refs {
		if !a.IsInline() {
			b.use(from, KindAddress, role, a.Name)
		}
	}
}

func (b *builder) network() {
	c := b.cfg
	for _, z := range c.Zones {
		id := b.id(KindZone, z.Name)
		id.VirtualRouter = z.VirtualRouter
		b.add(Object{ID: id, Description: z.Description, Values: []string{z.Mode.String()}, Source: evidence(c.Source[firemon.SourceKey(firemon.SourceZone, z.Name)], false)})
	}
	for _, i := range c.Interfaces {
		id := b.id(KindInterface, i.Name)
		id.Scope, id.VirtualRouter = ScopeDevice, i.VirtualRouter
		src := evidence(c.Source[firemon.SourceKey(firemon.SourceInterface, i.Name)], false)
		if bindings := c.Source[firemon.SourceKey(firemon.SourceInterfaceBinding, i.Name)]; len(bindings) > 0 && src.Origin == OriginUnknown {
			src = Source{Origin: OriginInferred, Lines: bindings, Reason: "interface referenced by a native zone or routing-table binding"}
		}
		values := make([]string, 0, len(i.Addresses))
		for _, p := range i.Addresses {
			values = append(values, p.String())
		}
		b.add(Object{ID: id, Source: src, Values: values, Description: i.Description, addr: traffic.NewAddressSet(i.Addresses...)})
		b.use(id, KindZone, "zone", i.Zone)
		b.use(id, KindAddress, "interface-address", i.AddressObjects...)
	}
	// StoneOS routes usually have no native name. Their path key distinguishes
	// same-prefix routes through different interfaces, next hops or metrics.
	for _, r := range c.Routes {
		id := b.id(KindRoute, cmp.Or(r.Name, r.Destination.String()))
		id.Scope, id.VirtualRouter, id.Table = ScopeDevice, r.VirtualRouter, "ipv4"
		if r.Destination.Addr().Is6() {
			id.Table = "ipv6"
		}
		key := firemon.RouteSourceName(r)
		if r.Name == "" {
			id.Path = key
			if _, ok := b.index.objects[id]; ok {
				continue
			} // duplicate identical native statements
		}
		b.add(Object{ID: id, Description: r.Description, Values: []string{r.Destination.String()}, addr: traffic.NewAddressSet(r.Destination), Source: evidence(c.Source[firemon.SourceKey(firemon.SourceRoute, key)], false)})
		b.use(id, KindAddress, "route-address", r.Objects...)
		b.use(id, KindInterface, "egress-interface", r.Interface)
	}
}

func (b *builder) resolve() {
	seen := make(map[Reference]bool)
	for _, op := range b.operands {
		target, ok := b.target(op)
		r := Reference{From: op.from, To: target, Role: op.role, Resolved: ok}
		if seen[r] {
			continue
		}
		seen[r] = true
		b.index.out[r.From] = append(b.index.out[r.From], r)
		b.index.in[r.To] = append(b.index.in[r.To], r)
	}
}

func (b *builder) target(op operand) (ID, bool) {
	scopes := []Scope{ScopeLocal, ScopeShared, ScopeBuiltin}
	if op.from.Scope == ScopeShared && b.index.objects[op.from].Shadowed {
		scopes = []Scope{ScopeShared, ScopeBuiltin}
	}
	if op.kind == KindInterface {
		scopes = []Scope{ScopeDevice}
	}
	for _, scope := range scopes {
		matches := b.names[symbol{scope, op.kind, op.name}]
		if len(matches) == 0 {
			continue
		}
		if len(matches) == 1 {
			return matches[0], true
		}
		// A routing-scoped use can disambiguate same-name network objects.
		if op.from.VirtualRouter != "" {
			var candidate ID
			n := 0
			for _, id := range matches {
				if id.VirtualRouter == op.from.VirtualRouter {
					candidate = id
					n++
				}
			}
			if n == 1 {
				return candidate, true
			}
		}
		break
	}
	missing := b.id(op.kind, op.name)
	missing.Scope = scopes[0]
	if op.kind == KindZone || op.kind == KindInterface {
		missing.VirtualRouter = op.from.VirtualRouter
	}
	return missing, false
}

func refValues(refs []firemon.AddressRef) []string {
	values := make([]string, 0, len(refs))
	for _, r := range refs {
		if value := strings.TrimSpace(r.String()); value != "" {
			values = append(values, value)
		}
	}
	return values
}

// Shadowed groups use their shared definitions. The effective firewall already
// supplies the exact sets of all other groups, including exclusions.
func (b *builder) shadowedGroups() {
	seen := make(map[ID]bool)
	var visit func(ID)
	visit = func(id ID) {
		o := b.index.objects[id]
		if !o.Shadowed || seen[id] {
			return
		}
		seen[id] = true
		for _, r := range b.index.out[id] {
			if !r.Resolved || r.Role != "member" {
				continue
			}
			visit(r.To)
			child := b.index.objects[r.To]
			o.addr = o.addr.Union(child.addr)
			o.svc = o.svc.Union(child.svc)
		}
		b.index.objects[id] = o
	}
	if d := b.cfg.Declarations; d != nil {
		for _, s := range d.Shared {
			if s.Shadowed {
				id := b.id(Kind(s.Kind.String()), s.Name)
				id.Scope = ScopeShared
				visit(id)
			}
		}
	}
}
