package catalog

import (
	"slices"

	"github.com/gatework/firemon"
)

// forwarding adds policy-based routing entries and dependencies from constructs
// the compiler does not evaluate, including QoS and DoS controls.
func (b *builder) forwarding() {
	c := b.cfg
	byUse := make(map[firemon.Use][]ID)
	byPolicy := make(map[string][]firemon.PolicyBinding)
	for _, binding := range c.PolicyBindings {
		byPolicy[binding.Policy] = append(byPolicy[binding.Policy], binding)
	}
	for i, p := range c.PolicyRoutes {
		u := p.ReferenceUse()
		id := b.id(KindPolicyRoute, p.Policy)
		id.Table, id.VirtualRouter, id.Path = u.Site.String(), p.VirtualRouter, p.ID
		byUse[u] = append(byUse[u], id)
		// Parsers also retain the native spelling of unmodelled operands such as schedules.
		alias := firemon.Use{Site: u.Site, ID: p.ID + " " + p.Policy}
		byUse[alias] = append(byUse[alias], id)
		b.policyRoute(id, u, p, byPolicy[p.Policy], i+1)
	}
	for _, u := range c.ExternalConstructs {
		b.external(u)
	}
	for _, e := range c.ExternalUses {
		op := e.ObjectOperand()
		if op.Kind == firemon.ObjectKindUnset {
			continue
		}
		u := firemon.Use{Site: e.Site, ID: e.ID}
		ids := byUse[u]
		if len(ids) == 1 {
			b.objectOperands(ids[0], []firemon.ObjectOperand{op})
		} else if u.ID != "" {
			b.objectOperands(b.external(u), []firemon.ObjectOperand{op})
		}
	}
}

func (b *builder) policyRoute(id ID, u firemon.Use, p firemon.PolicyRoute, bindings []firemon.PolicyBinding, position int) {
	values := slices.Concat(refValues(p.Source), refValues(p.Destination), p.Services)
	if p.NextHop.IsValid() {
		values = append(values, p.NextHop.String())
	}
	b.add(Object{ID: id, Source: b.useSource(u), Values: values, RuleNumber: position, Disabled: p.Disabled})
	b.objectOperands(id, p.ObjectOperands())
	b.use(id, KindInterface, "egress-interface", p.Interface)
	for _, binding := range bindings {
		b.use(id, KindInterface, "ingress-interface", binding.Interface)
		b.use(id, KindZone, "from-zone", binding.Zone)
	}
}

func (b *builder) external(u firemon.Use) ID {
	id := b.id(KindExternal, u.ID)
	id.Table = u.Site.String()
	if _, ok := b.index.objects[id]; !ok && u.ID != "" {
		b.add(Object{ID: id, Source: b.useSource(u)})
	}
	return id
}

func (b *builder) useSource(u firemon.Use) Source {
	return evidence(b.cfg.Source[firemon.SourceKey(u.Site.String(), u.ID)], false)
}
