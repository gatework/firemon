package migrate

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// checkZoneMapping records pairs of source zones which become indivisible
// on the target. Distinct implicit actions for the same target zone pair
// cannot be reproduced by a rule restricted to that pair.
func (tr *translator) checkZoneMapping() error {
	if len(tr.m.Zones) == 0 {
		return nil
	}
	zones, first := map[string]bool{}, map[string]string{}
	add := func(name string) {
		if name == "" || zones[name] {
			return
		}
		zones[name] = true
		tr.zoneNames = append(tr.zoneNames, name)
		target := tr.zone(name)
		if prior, ok := first[target]; ok {
			tr.zoneAliases = append(tr.zoneAliases, [2]string{prior, name})
		} else {
			first[target] = name
		}
	}
	for _, z := range tr.src.Zones {
		add(z.Name)
	}
	for _, i := range tr.src.Interfaces {
		add(i.Zone)
	}
	for _, r := range tr.src.Rules {
		for _, name := range r.From {
			add(name)
		}
		for _, name := range r.To {
			add(name)
		}
	}
	if len(tr.zoneAliases) > 0 && defaultAction(tr.src.Semantics.IntrazoneAction) != defaultAction(tr.src.Semantics.InterzoneAction) {
		pair := tr.zoneAliases[0]
		return fmt.Errorf("%w: source zones %q and %q both map to %q; their intrazone and interzone default actions differ", ErrZoneMapping, pair[0], pair[1], tr.zone(pair[0]))
	}
	return nil
}

func (tr *translator) mergesRuleZones(r *firemon.SecurityRule) bool {
	for _, pair := range tr.zoneAliases {
		for _, z := range tr.zoneNames {
			if r.Applies(pair[0], z) != r.Applies(pair[1], z) || r.Applies(z, pair[0]) != r.Applies(z, pair[1]) {
				return true
			}
		}
	}
	return false
}

// network translates virtual routers, zones, interfaces and static routes.
func (tr *translator) network() {
	counts := make(map[string]int, len(tr.src.VirtualRouters))
	for _, vr := range tr.src.VirtualRouters {
		counts[tr.vr(vr.Name)]++
	}
	for _, vr := range tr.src.VirtualRouters {
		name := tr.vr(vr.Name)
		if counts[name] > 1 {
			tr.item(ItemKindVirtualRouter, vr.Name, FidelityApproximate, "the mapping combines distinct source routing tables", name)
		} else {
			tr.item(ItemKindVirtualRouter, vr.Name, FidelityExact, "", name)
		}
		if slices.ContainsFunc(tr.out.VirtualRouters, func(v firemon.VirtualRouter) bool { return v.Name == name }) {
			continue
		}
		out := firemon.VirtualRouter{Name: name}
		tr.out.VirtualRouters = append(tr.out.VirtualRouters, out)
		if name != tr.t.Semantics.DefaultVirtualRouter {
			tr.changes.network = append(tr.changes.network, design.AddVirtualRouter{VirtualRouter: out})
		}
	}
	tr.networkZones()
	for _, i := range tr.src.Interfaces {
		tr.networkInterface(i)
	}
	for _, r := range tr.src.Routes {
		tr.route(r)
	}
}

func (tr *translator) networkZones() {
	members := map[string][]string{}
	for _, i := range tr.src.Interfaces {
		if i.Zone != "" && !i.Management {
			members[tr.zone(i.Zone)] = append(members[tr.zone(i.Zone)], tr.iface(i.Name))
		}
	}
	merged, created := map[string]bool{}, map[string]bool{}
	for _, pair := range tr.zoneAliases {
		merged[tr.zone(pair[0])] = true
	}
	for _, z := range tr.src.Zones {
		out := firemon.Zone{Name: tr.zone(z.Name), Mode: z.Mode, Description: z.Description}
		if z.VirtualRouter != "" {
			out.VirtualRouter = tr.vr(z.VirtualRouter)
		}
		if !created[out.Name] {
			created[out.Name] = true
			tr.out.Zones = append(tr.out.Zones, out)
			tr.changes.network = append(tr.changes.network, design.AddZone{Zone: out, Interfaces: members[out.Name]})
		}
		res := ruleResult{fidelity: FidelityExact}
		if z.Mode == firemon.ZoneModeLayer2 || z.Mode == firemon.ZoneModeTap {
			res.approximate("the zone is created; its bridging or tap setup (vswitch, virtual wire) is not translated")
		}
		if merged[out.Name] {
			res.approximate("the target zone represents multiple source zones")
		}
		tr.item(ItemKindZone, z.Name, res.fidelity, joinNotes(res.notes), out.Name)
	}
}

func (tr *translator) networkInterface(i firemon.Interface) {
	if i.Management {
		tr.item(ItemKindInterface, i.Name, FidelityUntranslatable, "configure the out-of-band management port separately")
		return
	}
	out := firemon.Interface{Name: tr.iface(i.Name), Addresses: i.Addresses, Description: i.Description}
	if i.Zone != "" {
		out.Zone = tr.zone(i.Zone)
	}
	if i.VirtualRouter != "" {
		out.VirtualRouter = tr.vr(i.VirtualRouter)
	}
	if len(out.Addresses) == 0 && out.VirtualRouter == "" && out.Zone == "" && out.Description == "" {
		tr.item(ItemKindInterface, i.Name, FidelityUntranslatable, "no translatable interface attributes; verify the physical port separately")
		return
	}
	tr.out.Interfaces = append(tr.out.Interfaces, out)
	tr.changes.network = append(tr.changes.network, design.AddInterface{Interface: out})
	f, reason := FidelityExact, ""
	if _, ok := tr.m.Interfaces[i.Name]; !ok {
		f, reason = FidelityApproximate, "name kept: map it to the target port"
		if len(i.Addresses) > 0 || i.Zone != "" || i.VirtualRouter != "" {
			tr.requireReview(ReviewForwarding, ItemKindInterface, i.Name, reason)
		}
	}
	if len(i.AddressObjects) > 0 {
		f, reason = FidelityApproximate, "addresses taken from objects are written as addresses"
	}
	tr.item(ItemKindInterface, i.Name, f, reason, out.Name)
}

func (tr *translator) route(r firemon.Route) {
	id := r.VirtualRouter + " " + r.Destination.String()
	if tr.managementPort(r.Interface) {
		tr.item(ItemKindRoute, id, FidelityUntranslatable, "the route uses the out-of-band management port")
		return
	}
	if r.Discard && !tr.caps.DiscardRoutes {
		tr.item(ItemKindRoute, id, FidelityUntranslatable, "the target cannot render a discard route")
		return
	}
	out := r
	// Named routing tables must keep parallel routes distinct after rendering.
	out.Name = tr.names.fresh(nsRoute, cmp.Or(r.Name, "route-"+r.Destination.String()))
	out.VirtualRouter = tr.vr(r.VirtualRouter)
	out.Objects = nil
	if r.NextVirtualRouter != "" {
		out.NextVirtualRouter = tr.vr(r.NextVirtualRouter)
	}
	if r.Interface != "" {
		out.Interface = tr.iface(r.Interface)
	}
	tr.out.Routes = append(tr.out.Routes, out)
	tr.changes.network = append(tr.changes.network, design.AddRoute{Route: out})
	tr.item(ItemKindRoute, id, FidelityExact, "", out.VirtualRouter+" "+out.Destination.String())
}

func (tr *translator) managementPort(name string) bool {
	i, ok := tr.fw.Interface(name)
	return ok && i.Management
}

func (tr *translator) zone(name string) string  { return mapped(tr.m.Zones, name) }
func (tr *translator) iface(name string) string { return mapped(tr.m.Interfaces, name) }

func (tr *translator) vr(name string) string {
	if t, ok := tr.m.VirtualRouters[name]; ok {
		return t
	}
	if name == tr.src.Semantics.DefaultVirtualRouter {
		return cmp.Or(tr.t.Semantics.DefaultVirtualRouter, name)
	}
	return name
}

func (tr *translator) zones(names []string) []string {
	out := make([]string, len(names))
	for i, z := range names {
		out[i] = tr.zone(z)
	}
	return out
}
