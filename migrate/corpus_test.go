package migrate_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/firemon/traffic"
)

// TestCorpus checks the actual command artifact, accounts for the source
// inventory and independently compares exact objects and rules. Output
// contains aggregate counts only, including on failure.
func TestCorpus(t *testing.T) {
	dir := os.Getenv("FIREMON_CORPUS")
	if dir == "" {
		t.Skip("FIREMON_CORPUS not set")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal("corpus directory failures=1")
	}
	stone, pan := platform(t, firemon.VendorHillstone), platform(t, firemon.VendorPaloAlto)
	var totals migrationCounts
	var failures int
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".txt" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			failures++
			continue
		}
		text := string(raw)
		from, to := stone, pan
		switch {
		case strings.Contains(text, "set rulebase security"):
			from, to = pan, stone
		case !strings.Contains(text, "Version 5.5"):
			continue
		}
		if !totals.checkPrivateArtifact(from, to, text) {
			failures++
		}
	}
	t.Logf("artifacts read back %d; source objects accounted %d/%d; exact object sets checked %d; exact rule matches checked %d; external constructs accounted %d/%d; exact/approximate/untranslatable items %d/%d/%d; mismatches %d; load/readback failures %d",
		totals.artifacts, totals.objects-totals.missingObjects, totals.objects, totals.exactObjects, totals.exactRules,
		totals.external-totals.missingExternal, totals.external, totals.exact, totals.approximate, totals.untranslatable, totals.mismatches, failures)
	t.Logf("management ports excluded %d; exact routing-policy bindings checked %d; ordered forwarding entries checked across ingresses %d", totals.management, totals.bindings, totals.forwarding)
	if totals.artifacts == 0 || totals.missingObjects+totals.missingExternal+totals.mismatches+failures != 0 {
		t.Fail()
	}
}

func (c *migrationCounts) checkPrivateArtifact(from, to bootstrap.Platform, text string) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false // neither a panic value nor a parser error may quote a backup
		}
	}()
	a, err := readTranslation(from, to, text, migrate.Mapping{})
	if err != nil {
		return false
	}
	c.artifacts++
	c.check(a.result, a.source, a.target)
	return true
}

type migrationCounts struct {
	artifacts, objects, missingObjects, exactObjects, exactRules              int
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
		if it.Fidelity != migrate.FidelityExact || key.kind == migrate.ItemKindSchedule {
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
		if !found || r.Action() != source.Action() || r.Spec().Disabled != source.Spec().Disabled {
			return false
		}
		union = union.Add(r.Match())
	}
	want := traffic.NewRegion(source.Match())
	return want.SubtractRegion(union).IsEmpty() && union.SubtractRegion(want).IsEmpty()
}
