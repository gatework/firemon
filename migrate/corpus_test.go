package migrate_test

import (
	"cmp"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/firemon/traffic"
)

// TestCorpus checks the actual command artifact, accounts for the source
// inventory and independently compares exact objects and rules. Output
// contains aggregate counts only, including on failure.
func TestCorpus(t *testing.T) {
	t.Parallel()
	stone, pan := platform(t, firemon.VendorHillstone), platform(t, firemon.VendorPaloAlto)
	corpus.Check(t, func(f corpus.File, c map[string]int) bool {
		from, to := stone, pan
		if f.Platform == "paloalto" {
			from, to = pan, stone
		}
		text := string(f.Data)
		views, err := from.ParseViewsContext(t.Context(), text)
		if err != nil || len(views) == 0 {
			c["parse_errors"]++
			return false
		}
		c["views"] += len(views)
		if len(views) > 1 || views[0].VirtualSystem != "" {
			c["unsupported_scope"]++
			return true
		}
		a, err := readTranslation(from, to, text, migrate.Mapping{})
		if err != nil {
			c["load_readback_failures"]++
			return false
		}
		c["artifacts"]++
		var n migrationCounts
		n.check(a.result, a.source, a.target)
		c["objects"] += n.objects
		c["missing_objects"] += n.missingObjects
		c["exact_objects"] += n.exactObjects
		c["exact_rules"] += n.exactRules
		c["external"] += n.external
		c["missing_external"] += n.missingExternal
		c["exact"] += n.exact
		c["approximate"] += n.approximate
		c["untranslatable"] += n.untranslatable
		c["mismatches"] += n.mismatches
		c["management"] += n.management
		c["bindings"] += n.bindings
		c["forwarding"] += n.forwarding
		if a.result.NeedsReview() {
			c["needs_review"]++
		}
		for _, r := range a.result.ReviewIssues {
			if r.Code == migrate.ReviewReadback && r.Kind != migrate.ItemKindUnset {
				c["readback_"+r.Kind.String()]++
				c["readback_records"]++
			} else {
				c["review_"+string(r.Code)]++
			}
		}
		return n.missingObjects+n.missingExternal+n.mismatches == 0
	})
}

type migrationCounts struct {
	objects, missingObjects, exactObjects, exactRules                         int
	external, missingExternal, exact, approximate, untranslatable, mismatches int
	management, bindings, forwarding                                          int
}

type sourceItem struct {
	kind migrate.ItemKind
	name string
}

func (c *migrationCounts) check(res migrate.Result, src, back *firemon.Firewall) {
	c.exact += res.Count(migrate.FidelityExact)
	c.approximate += res.Count(migrate.FidelityApproximate)
	c.untranslatable += res.Count(migrate.FidelityUntranslatable)
	c.checkRules(res.Items, src.Rules(), back)
	listed := make(map[sourceItem]migrate.Item)
	for _, it := range res.Items {
		listed[sourceItem{it.Kind, it.Source}] = it
		if it.Fidelity != migrate.FidelityExact && it.Reason == "" {
			c.mismatches++
		}
	}
	cfg := src.Config()
	for _, in := range cfg.Interfaces {
		if !in.Management {
			continue
		}
		c.management++
		it := listed[sourceItem{migrate.ItemKindInterface, in.Name}]
		if _, present := back.Interface(in.Name); present || it.Fidelity != migrate.FidelityUntranslatable || len(it.Target) != 0 {
			c.mismatches++
		}
	}
	c.checkForwarding(cfg.PolicyBindings, listed, src, back)
	for _, key := range declaredObjects(cfg) {
		c.objects++
		it, ok := listed[key]
		if !ok {
			c.missingObjects++
			continue
		}
		if it.Fidelity != migrate.FidelityExact {
			continue
		}
		c.exactObjects++
		if !exactCorpusObject(it, src, back) {
			c.mismatches++
		}
	}
	for _, e := range cfg.ExternalConstructs {
		c.external++
		if it, ok := listed[sourceItem{migrate.ItemKindExternal, e.ID}]; !ok || it.Fidelity != migrate.FidelityUntranslatable {
			c.missingExternal++
		}
	}
	if cfg.HAEnabled {
		c.external++
		if it, ok := listed[sourceItem{migrate.ItemKindExternal, "HA"}]; !ok || it.Fidelity != migrate.FidelityUntranslatable {
			c.missingExternal++
		}
	}
}

func (c *migrationCounts) checkForwarding(bindings []firemon.PolicyBinding, items map[sourceItem]migrate.Item, src, back *firemon.Firewall) {
	type ingress struct{ zone, port string }
	seen := make(map[ingress]bool)
	target := make(map[string]firemon.PolicyBinding)
	for _, b := range back.Config().PolicyBindings {
		target[b.Policy+"@"+b.Zone+b.Interface] = b
	}
	for _, b := range bindings {
		it, ok := items[sourceItem{migrate.ItemKindPolicyBinding, b.Policy + "@" + b.Zone + b.Interface}]
		if !ok {
			c.mismatches++
			continue
		}
		if it.Fidelity == migrate.FidelityExact {
			c.bindings++
			if len(it.Target) == 0 {
				c.mismatches++
			}
			for _, name := range it.Target {
				got, found := target[name]
				if !found || got.Zone != b.Zone || got.Interface != b.Interface {
					c.mismatches++
				}
			}
		}
		in := ingress{b.Zone, b.Interface}
		if seen[in] {
			continue
		}
		seen[in] = true
		before, after := src.PolicyRoutesFor(b.Zone, b.Interface), back.PolicyRoutesFor(b.Zone, b.Interface)
		for _, r := range before {
			it, found := items[sourceItem{migrate.ItemKindPolicyRoute, r.Spec().Policy + "/" + r.Spec().ID}]
			if !found {
				c.mismatches++
			}
			if it.Fidelity != migrate.FidelityExact {
				continue
			}
			c.forwarding++
			at := slices.IndexFunc(after, func(e *firemon.PBRRule) bool {
				return slices.Contains(it.Target, e.Spec().Policy) || slices.Contains(it.Target, e.Spec().Policy+"/"+e.Spec().ID)
			})
			if at < 0 || !r.Match().ContainsSpace(after[at].Match()) || !after[at].Match().ContainsSpace(r.Match()) {
				c.mismatches++
				continue
			}
			after = after[at+1:]
		}
	}
}

// Rule IDs may repeat in the source. Check the sequence of source items
// and the position of every emitted rule, including explicit defaults.
func (c *migrationCounts) checkRules(items []migrate.Item, rules []*firemon.SecurityRule, back *firemon.Firewall) {
	next, position := 0, -1
	for _, it := range items {
		if it.Kind != migrate.ItemKindRule && it.Kind != migrate.ItemKindDefault {
			continue
		}
		for _, id := range it.Target {
			r, ok := back.Rule(id)
			if !ok || r.RuleNumber() <= position {
				c.mismatches++
				continue
			}
			position = r.RuleNumber()
		}
		if it.Kind == migrate.ItemKindDefault {
			continue
		}
		if next >= len(rules) || it.Source != rules[next].ID() {
			c.mismatches++
			return
		}
		if it.Fidelity == migrate.FidelityExact && len(it.Target) != 0 {
			c.exactRules++
			if !exactCorpusRule(it, rules[next], back) {
				c.mismatches++
			}
		}
		next++
	}
	if next != len(rules) {
		c.mismatches++
	}
}

func declaredObjects(cfg *firemon.Config) []sourceItem {
	var objects []sourceItem
	add := func(kind migrate.ItemKind, name string, predefined bool) {
		if !predefined {
			objects = append(objects, sourceItem{kind, name})
		}
	}
	for _, a := range cfg.Addresses {
		add(migrate.ItemKindAddress, a.Name, a.Predefined)
	}
	for _, g := range cfg.AddressGroups {
		add(migrate.ItemKindAddressGroup, g.Name, g.Predefined)
	}
	for _, s := range cfg.Services {
		add(migrate.ItemKindService, s.Name, s.Predefined)
	}
	for _, g := range cfg.ServiceGroups {
		add(migrate.ItemKindServiceGroup, g.Name, g.Predefined)
	}
	for _, s := range cfg.Schedules {
		add(migrate.ItemKindSchedule, s.Name, false)
	}
	return objects
}

func exactCorpusObject(it migrate.Item, src, back *firemon.Firewall) bool {
	if len(it.Target) != 1 {
		return false
	}
	if it.Kind == migrate.ItemKindSchedule {
		return sameSchedule(src.Config(), back.Config(), it.Source, it.Target[0])
	}
	if it.Kind == migrate.ItemKindAddress || it.Kind == migrate.ItemKindAddressGroup {
		want, ok := src.Address(it.Source)
		got, found := back.Address(it.Target[0])
		return ok && found && want.Equal(got)
	}
	want, ok := src.Service(it.Source)
	got, found := back.Service(it.Target[0])
	return ok && found && want.Equal(got)
}

func exactCorpusRule(it migrate.Item, source *firemon.SecurityRule, back *firemon.Firewall) bool {
	var union traffic.Region
	for _, id := range it.Target {
		r, found := back.Rule(id)
		if !found || r.Action() != source.Action() || r.Spec().Disabled != source.Spec().Disabled || r.Spec().Log != source.Spec().Log {
			return false
		}
		union = union.Add(r.Match())
	}
	want := traffic.NewRegion(source.Match())
	return want.SubtractRegion(union).IsEmpty() && union.SubtractRegion(want).IsEmpty()
}

// Exercise both sides of every absolute or recurring boundary using the
// original instant and each model's own clock.
func sameSchedule(src, dst *firemon.Config, name, target string) bool {
	find := func(cfg *firemon.Config, id string) *firemon.Schedule {
		for i := range cfg.Schedules {
			if cfg.Schedules[i].Name == id {
				return &cfg.Schedules[i]
			}
		}
		return nil
	}
	a, b := find(src, name), find(dst, target)
	if a == nil || b == nil || a.Unsupported != "" || b.Unsupported != "" {
		return false
	}
	local := func(at time.Time, loc *time.Location) time.Time {
		if loc == nil {
			return at.UTC()
		}
		return at.In(loc)
	}
	same := func(at time.Time) bool {
		for _, when := range []time.Time{at.Add(-time.Second), at, at.Add(time.Second)} {
			if a.ActiveAt(local(when, src.Location)) != b.ActiveAt(local(when, dst.Location)) {
				return false
			}
		}
		return true
	}
	for i, s := range []*firemon.Schedule{a, b} {
		loc := cmp.Or([]*time.Location{src.Location, dst.Location}[i], time.UTC)
		for _, w := range s.Windows {
			if !same(w.Start) || !same(w.End) {
				return false
			}
		}
		for _, r := range s.Recurrences {
			for day := 1; day <= 31; day++ {
				start := time.Date(2026, time.January, day, 0, 0, 0, 0, loc)
				if !same(start.Add(r.Start)) || !same(start.Add(r.End)) {
					return false
				}
			}
		}
	}
	return true
}
