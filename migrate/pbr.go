package migrate

import (
	"net/netip"
	"slices"
	"strconv"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// policyRoutes translates policy-based routing. Targets differ in how
// entries meet their bindings: on PAN-OS every forwarding rule owns its
// ingress zones or interfaces (Capabilities.PerRulePolicyRouteID); on
// StoneOS one ordered policy is bound to each ingress. Each source entry
// keeps its place in the order of every ingress it applies to.
func (tr *translator) policyRoutes() {
	var bindings []firemon.PolicyBinding
	for _, b := range tr.src.PolicyBindings {
		if tr.managementPort(b.Interface) {
			tr.item(ItemKindPolicyBinding, b.Policy+"@"+b.Interface, FidelityUntranslatable, "the policy is bound to the out-of-band management port")
			continue
		}
		bindings = append(bindings, b)
	}
	if tr.caps.PerRulePolicyRouteID != "" {
		tr.perRulePolicyRoutes(bindings)
		return
	}
	tr.perIngressPolicyRoutes(bindings)
}

// pbrSource names one source entry in items.
func pbrSource(r firemon.PolicyRoute) string { return r.Policy + "/" + r.ID }

// pbrEntry translates the match and forwarding of one entry; the policy,
// ID and bindings are the caller's.
func (tr *translator) pbrEntry(r firemon.PolicyRoute) (firemon.PolicyRoute, ruleResult) {
	res := ruleResult{fidelity: FidelityExact}
	out := firemon.PolicyRoute{VirtualRouter: tr.vr(r.VirtualRouter), NextHop: r.NextHop, Disabled: r.Disabled}
	if len(r.Conditions) > 0 {
		res.untranslatable("criteria beyond addresses and services (users, applications, schedules, path monitoring) are not translated")
	}
	if tr.caps.SymmetricReturn {
		out.SymmetricReturn, out.ReturnNextHops = r.SymmetricReturn, slices.Clone(r.ReturnNextHops)
	} else if r.SymmetricReturn {
		res.untranslatable("the target policy cannot preserve symmetric return for established sessions")
	} else if len(r.ReturnNextHops) != 0 {
		res.notes = append(res.notes, "the disabled symmetric return gateway list is not carried over")
	}
	if (r.NegateSource || r.NegateDestination) && !tr.caps.NegateAddresses {
		res.untranslatable("the target cannot negate policy route addresses")
	}
	out.NegateSource, out.NegateDestination = r.NegateSource, r.NegateDestination
	id := r.Policy + "_" + r.ID
	out.Source = tr.operands(&res, r.Source, false, nil, "source", id)
	out.Destination = tr.operands(&res, r.Destination, false, nil, "destination", id)
	for _, s := range r.Services {
		if set, known := tr.fw.Service(s); known && set.IsAny() {
			out.Services = nil
			break
		}
		name, why, ok := tr.serviceName(s)
		switch {
		case !ok:
			res.untranslatable("service " + s + ": " + why)
		case why != "":
			res.approximate(why)
			out.Services = append(out.Services, name)
		default:
			out.Services = append(out.Services, name)
		}
	}
	switch r.Action {
	case firemon.PolicyRouteForward:
		tr.pbrForwarding(&res, &out, r)
	case firemon.PolicyRouteDiscard, firemon.PolicyRouteBypass:
		if !tr.caps.PolicyRouteActions || r.Interface != "" || r.NextHop.IsValid() {
			res.untranslatable("the target cannot preserve the policy route action")
		}
		out.Action = r.Action
	default:
		res.untranslatable("unknown policy route action")
	}
	return out, res
}

// pbrForwarding sets where the entry forwards. PAN-OS forwards through an
// egress interface, found from the next hop when the source names none;
// StoneOS forwards to a next hop and reaches it by its routes.
func (tr *translator) pbrForwarding(res *ruleResult, out *firemon.PolicyRoute, r firemon.PolicyRoute) {
	if tr.managementPort(r.Interface) {
		res.untranslatable("the policy route forwards through the out-of-band management port")
		return
	}
	explicit := tr.caps.PerRulePolicyRouteID != ""
	if explicit && r.Interface != "" {
		out.Interface = tr.iface(r.Interface)
		return
	}
	if !r.NextHop.IsValid() {
		res.untranslatable("the target requires a reachable next hop for this policy route")
		return
	}
	if !explicit && r.Interface == "" {
		return // both sides use their routing table to reach the next hop
	}
	vr := cmpVR(r.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter)
	exits, lost := tr.fw.Forward(vr, traffic.AddressRange(r.NextHop, r.NextHop))
	if len(exits) != 1 || !lost.IsEmpty() || exits[0].Interface == "" {
		res.untranslatable("the routing table does not establish one forwarding interface for the next hop")
		return
	}
	exit := exits[0]
	if !explicit {
		if exit.Interface != r.Interface || (exit.NextHop.IsValid() && exit.NextHop != r.NextHop) {
			res.untranslatable("the target's next-hop lookup would change the explicit forwarding interface or gateway")
		}
		return
	}
	out.Interface = tr.iface(exit.Interface)
	if exit.NextHop.IsValid() && exit.NextHop != r.NextHop {
		out.NextHop = exit.NextHop
		res.approximate("the recursively resolved next hop is written as a fixed gateway")
	}
}

// perRulePolicyRoutes writes one forwarding rule per source entry, bound
// to the ingresses of its source policy.
func (tr *translator) perRulePolicyRoutes(bindings []firemon.PolicyBinding) {
	created := map[string][]string{} // source policy -> target rules
	for _, r := range tr.src.PolicyRoutes {
		out, res := tr.pbrEntry(r)
		if res.fidelity == FidelityUntranslatable {
			tr.item(ItemKindPolicyRoute, pbrSource(r), res.fidelity, joinNotes(res.notes))
			continue
		}
		if !slices.ContainsFunc(bindings, func(b firemon.PolicyBinding) bool { return b.Policy == r.Policy }) {
			tr.item(ItemKindPolicyRoute, pbrSource(r), FidelityApproximate, "the policy has no data-plane ingress and is not written")
			continue
		}
		name := r.Policy
		if tr.entries(r.Policy) > 1 {
			name += "-" + r.ID
		}
		out.Policy, out.ID = tr.names.fresh(nsPolicyRoute, name), tr.caps.PerRulePolicyRouteID
		tr.out.PolicyRoutes = append(tr.out.PolicyRoutes, out)
		tr.changes.pbr = append(tr.changes.pbr, design.AddPolicyRoute{Route: out})
		for _, b := range bindings {
			if b.Policy != r.Policy {
				continue
			}
			tb := tr.binding(b, out.Policy)
			tr.out.PolicyBindings = append(tr.out.PolicyBindings, tb)
			tr.changes.pbr = append(tr.changes.pbr, design.AddPolicyBinding{Binding: tb})
		}
		created[r.Policy] = append(created[r.Policy], out.Policy)
		tr.item(ItemKindPolicyRoute, pbrSource(r), res.fidelity, joinNotes(res.notes), out.Policy)
	}
	for _, b := range bindings {
		tr.bindingItem(b, created[b.Policy]...)
	}
}

// ingress is one zone or interface that policy routes are bound to.
type ingress struct{ zone, iface string }

func (i ingress) String() string { return i.zone + i.iface }

// perIngressPolicyRoutes writes one ordered policy per ingress, with every
// source entry bound to it in source order.
func (tr *translator) perIngressPolicyRoutes(bindings []firemon.PolicyBinding) {
	var ingresses []ingress
	policies := map[ingress][]string{}
	for _, b := range bindings {
		in := ingress{zone: b.Zone, iface: b.Interface}
		if !slices.Contains(ingresses, in) {
			ingresses = append(ingresses, in)
		}
		if !slices.Contains(policies[in], b.Policy) {
			policies[in] = append(policies[in], b.Policy)
		}
	}
	type entry struct {
		res     ruleResult
		targets []string
	}
	entries := make([]entry, len(tr.src.PolicyRoutes))
	created := map[firemon.PolicyBinding]string{}
	for _, in := range ingresses {
		name := "pbr-" + in.String()
		if len(policies[in]) == 1 {
			name = policies[in][0]
		}
		policy, n := tr.names.fresh(nsPolicyRoute, name), 0
		for i, r := range tr.src.PolicyRoutes {
			if !slices.Contains(policies[in], r.Policy) {
				continue
			}
			out, res := tr.pbrEntry(r)
			entries[i].res = res
			if res.fidelity == FidelityUntranslatable {
				continue
			}
			n++
			out.Policy, out.ID = policy, strconv.Itoa(n)
			tr.out.PolicyRoutes = append(tr.out.PolicyRoutes, out)
			tr.changes.pbr = append(tr.changes.pbr, design.AddPolicyRoute{Route: out})
			entries[i].targets = append(entries[i].targets, policy+"/"+out.ID)
			created[firemon.PolicyBinding{Policy: r.Policy, Zone: in.zone, Interface: in.iface}] = policy
		}
		if n == 0 {
			continue
		}
		tb := tr.binding(firemon.PolicyBinding{Zone: in.zone, Interface: in.iface}, policy)
		tr.out.PolicyBindings = append(tr.out.PolicyBindings, tb)
		tr.changes.pbr = append(tr.changes.pbr, design.AddPolicyBinding{Binding: tb})
	}
	for i, r := range tr.src.PolicyRoutes {
		e := entries[i]
		switch {
		case e.res.fidelity == FidelityUntranslatable:
			tr.item(ItemKindPolicyRoute, pbrSource(r), e.res.fidelity, joinNotes(e.res.notes))
		case len(e.targets) == 0:
			tr.item(ItemKindPolicyRoute, pbrSource(r), FidelityApproximate, "the policy is bound to no zone or interface: it routes nothing and is not written")
		default:
			tr.item(ItemKindPolicyRoute, pbrSource(r), e.res.fidelity, joinNotes(e.res.notes), e.targets...)
		}
	}
	for _, b := range bindings {
		if policy, ok := created[b]; ok {
			tr.bindingItem(b, policy)
		} else {
			tr.bindingItem(b)
		}
	}
}

// entries counts the entries of a source policy.
func (tr *translator) entries(policy string) int {
	n := 0
	for _, r := range tr.src.PolicyRoutes {
		if r.Policy == policy {
			n++
		}
	}
	return n
}

// binding maps a source binding's ingress onto the target policy.
func (tr *translator) binding(b firemon.PolicyBinding, policy string) firemon.PolicyBinding {
	out := firemon.PolicyBinding{Policy: policy}
	if b.Zone != "" {
		out.Zone = tr.zone(b.Zone)
	} else {
		out.Interface = tr.iface(b.Interface)
	}
	return out
}

func (tr *translator) bindingItem(b firemon.PolicyBinding, policies ...string) {
	src := b.Policy + "@" + b.Zone + b.Interface
	if len(policies) == 0 {
		tr.item(ItemKindPolicyBinding, src, FidelityUntranslatable, "none of the policy's entries could be translated")
		return
	}
	at := tr.zone(b.Zone)
	if b.Zone == "" {
		at = tr.iface(b.Interface)
	}
	targets := make([]string, len(policies))
	for i, p := range policies {
		targets[i] = p + "@" + at
	}
	tr.item(ItemKindPolicyBinding, src, FidelityExact, "", targets...)
}

// verifyPolicyRoutes compares each source entry with every read-back entry
// made from it. Equal next-hop commands alone do not establish equal exits.
func (tr *translator) verifyPolicyRoutes(items []Item, back *firemon.Firewall) {
	source := tr.fw.PolicyRoutes()
	target := make(map[string]*firemon.PBRRule)
	for _, r := range back.PolicyRoutes() {
		id := pbrSource(r.Spec())
		if tr.caps.PerRulePolicyRouteID != "" {
			id = r.Spec().Policy
		}
		target[id] = r
	}
	next := 0 // source entries and report items share device order
	for i := range items {
		it := &items[i]
		if it.Kind != ItemKindPolicyRoute {
			continue
		}
		before := source[next]
		next++
		if it.Fidelity != FidelityExact {
			continue
		}
		for _, id := range it.Target {
			after := target[id]
			if after == nil || !before.DecidableFor(false) || !after.DecidableFor(false) ||
				before.Spec().Disabled != after.Spec().Disabled || !before.Match().ContainsSpace(after.Match()) || !after.Match().ContainsSpace(before.Match()) ||
				before.Spec().Action != after.Spec().Action ||
				before.Spec().Action == firemon.PolicyRouteForward && !tr.sameForwardingExits(before.Egresses(), after.Egresses(), false) {
				it.review("the policy route's match or forwarding could not be verified against the source")
				break
			}
		}
	}
}

func (tr *translator) sameForwardingExits(source, target []firemon.Egress, compareDestinations bool) bool {
	if len(source) == 0 || len(source) != len(target) {
		return false
	}
	type exit struct {
		vr, iface, zone, addresses string
		gateway                    netip.Addr
	}
	// Policy routes resolve a next hop, while a static lookup partitions the
	// packet destinations among potentially overlapping and equal-cost exits.
	addresses := func(e firemon.Egress) string {
		if compareDestinations {
			return e.Addresses.String()
		}
		return ""
	}
	actual := make(map[exit]int, len(target))
	for _, e := range target {
		actual[exit{cmpVR(e.Route.VirtualRouter, tr.t.Semantics.DefaultVirtualRouter), e.Interface, e.Zone, addresses(e), e.NextHop}]++
	}
	for _, e := range source {
		vr := tr.vr(cmpVR(e.Route.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter))
		want := exit{vr, tr.iface(e.Interface), tr.zone(e.Zone), addresses(e), e.NextHop}
		if e.Interface == "" || actual[want] == 0 {
			return false
		}
		actual[want]--
	}
	return true
}
