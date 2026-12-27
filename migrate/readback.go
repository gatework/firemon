package migrate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/gatework/firemon"
)

// records indexes the target definitions referred to by the report. A NAT
// identifier can name both translations, or one entry in each ordered list.
type recordKey struct {
	kind ItemKind
	name string
}

type records struct {
	entries map[recordKey][]string
	err     error
}

// differences includes records with no corresponding source item. In particular
// an extra route may forward a prefix that no source route ever mentioned.
func (r *records) differences(other *records) ([]ReviewIssue, string) {
	if err := cmp.Or(r.err, other.err); err != nil {
		return nil, err.Error()
	}
	var diff []ReviewIssue
	add := func(k recordKey, change string) {
		diff = append(diff, ReviewIssue{Code: ReviewReadback, Kind: k.kind, Source: k.name, Reason: fmt.Sprintf("%s %s %q", change, k.kind, k.name)})
	}
	for k, expected := range r.entries {
		actual, found := other.entries[k]
		switch {
		case !found:
			add(k, "missing")
		case !slices.Equal(expected, actual):
			add(k, "changed")
		}
	}
	for k := range other.entries {
		if _, ok := r.entries[k]; !ok {
			add(k, "unexpected")
		}
	}
	if len(diff) == 0 {
		return nil, ""
	}
	slices.SortFunc(diff, func(a, b ReviewIssue) int { return cmp.Compare(a.Reason, b.Reason) })
	return diff, fmt.Sprintf("target command readback differs in %d records, first difference: %s", len(diff), diff[0].Reason)
}

func (r *records) same(other *records, key recordKey) bool {
	switch key.kind {
	case ItemKindAddressGroup:
		key.kind = ItemKindAddress
	case ItemKindServiceGroup:
		key.kind = ItemKindService
	case ItemKindDefault:
		key.kind = ItemKindRule
	case ItemKindUnset, ItemKindExternal:
		return false
	case ItemKindVirtualRouter, ItemKindZone, ItemKindInterface, ItemKindRoute, ItemKindSchedule, ItemKindAddress,
		ItemKindService, ItemKindRule, ItemKindNAT, ItemKindPolicyRoute, ItemKindPolicyBinding:
	}
	return len(r.entries[key]) != 0 && slices.Equal(r.entries[key], other.entries[key])
}

func (r *records) add(kind ItemKind, name string, value any) {
	key := recordKey{kind, name}
	if raw, err := json.Marshal(value); err == nil {
		r.entries[key] = append(r.entries[key], string(raw))
	} else if r.err == nil {
		r.err = fmt.Errorf("cannot compare %s %q: %w", kind, name, err)
	}
}

// A resolved set normalizes the syntax, but cannot prove that the object
// retained its description or tags used by dynamic groups.
type resolvedObject struct {
	Values      string
	Description string
	Tags        []string
}

// targetRecords compares normalized, compiled matches so equivalent target
// syntax (an inline address and an address object) has the same meaning.
// Unresolved definitions retain their declarative representation.
func targetRecords(cfg *firemon.Config, fw *firemon.Firewall) *records {
	r := &records{entries: make(map[recordKey][]string)}
	for _, name := range fw.VirtualRouters() {
		r.add(ItemKindVirtualRouter, name, name)
	}
	for _, z := range cfg.Zones {
		z.Mode = cmp.Or(z.Mode, firemon.ZoneModeLayer3)
		r.add(ItemKindZone, z.Name, z)
	}
	for _, in := range cfg.Interfaces {
		r.add(ItemKindInterface, in.Name, in)
	}
	for _, route := range cfg.Routes {
		route.Name = "" // some platforms generate names for unnamed routes
		r.add(ItemKindRoute, route.VirtualRouter+" "+route.Destination.String(), route)
	}
	address := func(name, description string, tags []string, raw any) {
		if set, ok := fw.Address(name); ok {
			raw = resolvedObject{set.String(), description, slices.Sorted(slices.Values(tags))}
		}
		r.add(ItemKindAddress, name, raw)
	}
	for _, a := range cfg.Addresses {
		// The parser may supply built-in addresses even without a command.
		if !a.Predefined {
			address(a.Name, a.Description, a.Tags, a)
		}
	}
	for _, g := range cfg.AddressGroups {
		address(g.Name, g.Description, g.Tags, g)
	}
	service := func(name, description string, tags []string, raw any) {
		if set, ok := fw.Service(name); ok {
			raw = resolvedObject{set.String(), description, slices.Sorted(slices.Values(tags))}
		}
		r.add(ItemKindService, name, raw)
	}
	for _, s := range cfg.Services {
		service(s.Name, s.Description, s.Tags, s)
	}
	for _, g := range cfg.ServiceGroups {
		service(g.Name, g.Description, g.Tags, g)
	}
	schedules := make(map[string]firemon.Schedule, len(cfg.Schedules))
	for _, s := range cfg.Schedules {
		r.add(ItemKindSchedule, s.Name, s)
		s.Description = "" // a schedule's label does not affect its rule
		schedules[s.Name] = s
	}
	for _, rule := range fw.Rules() {
		s := rule.Spec()
		if rule.Decidable() {
			s.Source, s.Destination, s.Services, s.ServiceEntries = nil, nil, nil, nil
			s.NegateSource, s.NegateDestination = false, false
		}
		r.add(ItemKindRule, s.ID, []any{s, rule.RuleNumber(), rule.Match().String(), rule.Bound().String(), rule.DstDomains().String(), schedules[s.Schedule]})
	}
	for _, p := range fw.PolicyRoutes() {
		s := p.Spec()
		s.VirtualRouter = cmp.Or(s.VirtualRouter, cfg.Semantics.DefaultVirtualRouter)
		s.Source, s.Destination, s.Services = nil, nil, nil
		entry := []any{s, p.RuleNumber(), p.Match().String(), p.Bound().String(), p.DstDomains().String()}
		r.add(ItemKindPolicyRoute, s.Policy, entry)
		r.add(ItemKindPolicyRoute, pbrSource(s), entry)
	}
	for _, b := range cfg.PolicyBindings {
		r.add(ItemKindPolicyBinding, b.Policy+"@"+b.Zone+b.Interface, b)
	}
	r.nat(cfg, fw)
	return r
}

func (r *records) nat(cfg *firemon.Config, fw *firemon.Firewall) {
	for _, n := range fw.NATRules() {
		s := n.Spec()
		s.Name = "" // the target may use its numeric ID as name
		s.VirtualRouter = cmp.Or(s.VirtualRouter, cfg.Semantics.DefaultVirtualRouter)
		if n.Decidable() {
			s.Source, s.Destination, s.Services = nil, nil, nil
			s.TranslatedSource.Addresses, s.TranslatedDestination.Addresses = nil, nil
			// With a single backend, destination translation has no address
			// offset or pool choice to distinguish on readback.
			if _, one := n.Translated(firemon.NATKindDestination).Single(); one {
				s.TranslatedDestination.StaticIP = false
			}
		}
		r.add(ItemKindNAT, s.ID, []any{"dynamic", s, n.RuleNumber(), n.Match().String(), n.Bound().String(),
			n.Translated(firemon.NATKindSource).String(), n.Translated(firemon.NATKindDestination).String()})
	}
	for i, m := range fw.StaticMappings() {
		s := m.Spec()
		s.Name = ""
		s.VirtualRouter = cmp.Or(s.VirtualRouter, cfg.Semantics.DefaultVirtualRouter)
		if len(m.Issues()) == 0 {
			s.Real, s.Mapped = firemon.AddressRef{}, firemon.AddressRef{}
		}
		r.add(ItemKindNAT, s.ID, []any{"static", s, i, m.Real().String(), m.Mapped().String()})
	}
}
