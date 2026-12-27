package oracle_test

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// migrateLoop translates a configuration to the other vendor, reads the
// rendered target back, and decides the boundary packets of every source
// rule on both. Where the source decision is settled and every rule that
// could take part in it translated exactly, the target must decide the
// same action: the migrated policy behaves as the source, first match
// included.
func migrateLoop(d device, counts corpusCounts) (compared, explained int, failures []string) {
	src := d.fw.Config()
	to := firemon.VendorPaloAlto
	if src.Vendor == firemon.VendorPaloAlto {
		to = firemon.VendorHillstone
	}
	p, err := bootstrap.Lookup(to, time.UTC, nil)
	if err != nil {
		return compared, explained, append(failures, err.Error())
	}
	target, err := bootstrap.MigrationTarget(p)
	if err != nil {
		return compared, explained, append(failures, err.Error())
	}
	res, err := migrate.Translate(src, migrate.Mapping{}, target)
	if err != nil {
		return compared, explained, append(failures, err.Error())
	}
	script := res.Script
	text := strings.Join(script.Commands, "\n") + "\n"
	if to == firemon.VendorPaloAlto {
		text, err = panApply("", script.Commands)
		if err != nil {
			return compared, explained, append(failures, err.Error())
		}
	}
	backCfg, err := p.Parse(text)
	if err != nil {
		return compared, explained, append(failures, err.Error())
	}
	back, err := firemon.Compile(backCfg)
	if err != nil {
		return compared, explained, append(failures, err.Error())
	}
	if res.ReadbackFingerprint != back.Fingerprint() {
		return 0, 0, []string{"migration command replay changed the readback fingerprint"}
	}
	trace, err := ruleTrace(d.fw.Rules(), res.Items)
	if err != nil {
		return 0, 0, []string{err.Error()}
	}
	zones := zoneNames(d.fw)
	for _, r := range d.fw.Rules() {
		if r.Ignored() {
			continue
		}
		for _, pkt := range boundaryPackets(r, zones) {
			counts["candidates"]++
			vs := oracle.Decide(d.fw, pkt, at)
			if !vs.Settled() {
				counts["source_indeterminate"]++
				continue
			}
			vt := oracle.Decide(back, pkt, at)
			if vt.Action() == vs.Action() && vt.Settled() {
				compared++
				continue
			}
			// A deny is never weakened: what a source deny rule blocks the
			// target does not permit, whatever the fidelity of the rules.
			if denied := vs.Rule != nil && vs.Action() == firemon.ActionDeny; denied && vt.Action() == firemon.ActionPermit &&
				!(trace.byRule[vs.Rule].Fidelity == migrate.FidelityUntranslatable && slices.Contains(res.DisabledDenies, ruleID(vs.Rule))) {
				failures = append(failures, fmt.Sprintf("packet %v: denied by source rule %s, permitted on the target by %s (from %s)",
					pkt, name(vs.Rule), name(vt.Rule), trace.origin[ruleID(vt.Rule)].Source))
				continue
			}
			if vs.Action() == firemon.ActionDeny && vt.Settled() && vt.Action() == firemon.ActionPermit {
				counts["denied_to_permit_review"]++
				if !res.NeedsReview() {
					failures = append(failures, "changed denial without review")
					continue
				}
			}
			if why := trace.explain(d.fw, pkt, vs, vt); why != "" {
				counts[why]++
				explained++
				continue
			}
			if len(failures) < 10 {
				failures = append(failures, fmt.Sprintf("packet %v: source %s %s, target %s (from %s) %s settled %v",
					pkt, name(vs.Rule), vs.Action(), name(vt.Rule), trace.origin[ruleID(vt.Rule)].Source, vt.Action(), vt.Settled()))
			}
		}
	}
	natExact := map[string]bool{}
	for _, it := range res.Items {
		if it.Kind == migrate.ItemKindNAT {
			prior, seen := natExact[it.Source]
			natExact[it.Source] = (!seen || prior) && it.Fidelity == migrate.FidelityExact
		}
	}
	failures = append(failures, natAgrees(d.fw, back, natExact)...)
	return compared, explained, failures
}

// natAgrees checks that every internal server a source NAT entry
// translated exactly publishes at the same public addresses on the target,
// by looking the server up both before and after.
func natAgrees(src, dst *firemon.Firewall, exact map[string]bool) []string {
	before := query.New(src, query.Options{Now: func() time.Time { return at }})
	after := query.New(dst, query.Options{Now: func() time.Time { return at }})
	published := func(e *query.Engine, addr traffic.AddressSet) []string {
		var out []string
		for _, u := range e.NATLookup(addr, traffic.ServiceSet{}) {
			if u.Role == query.NATRolePublished && u.State == query.NATStateActive {
				if s := u.Match.Dst.String(); !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	var failures []string
	check := func(id string, inside traffic.AddressSet) {
		if !exact[id] {
			return
		}
		if _, ok := inside.Single(); !ok {
			return
		}
		b, a := published(before, inside), published(after, inside)
		if !slices.Equal(a, b) {
			failures = append(failures, fmt.Sprintf("nat %s: %s published at %v, after migration at %v", id, inside, b, a))
		}
	}
	for _, r := range src.NATRulesFor(firemon.NATKindDestination) {
		if !r.Spec().Disabled && r.Decidable() && !r.Exempts() {
			check(r.Spec().ID, r.Translated(firemon.NATKindDestination))
		}
	}
	for _, m := range src.StaticMappings() {
		if m.Enabled() {
			id := m.Spec().ID
			if !m.Spec().InboundOnly {
				id = "static " + id
			}
			check(id, m.Real())
		}
	}
	return failures
}

// Source identifiers can repeat. Bind each decision by its actual position
// and map the emitted target IDs back to that particular source item.
type translationTrace struct {
	byRule   map[*firemon.SecurityRule]migrate.Item
	origin   map[string]migrate.Item
	defaults map[string]migrate.Item
}

func ruleTrace(rules []*firemon.SecurityRule, items []migrate.Item) (translationTrace, error) {
	tr := translationTrace{byRule: make(map[*firemon.SecurityRule]migrate.Item), origin: make(map[string]migrate.Item), defaults: make(map[string]migrate.Item)}
	n := 0
	for _, it := range items {
		if it.Kind != migrate.ItemKindRule && it.Kind != migrate.ItemKindDefault {
			continue
		}
		if it.Kind == migrate.ItemKindRule {
			if n >= len(rules) || rules[n].ID() != it.Source {
				return tr, fmt.Errorf("source order diverged at %d", n)
			}
			tr.byRule[rules[n]] = it
			n++
		} else {
			tr.defaults[it.Source] = it
		}
		for _, id := range it.Target {
			if _, present := tr.origin[id]; present {
				return tr, fmt.Errorf("target has multiple origins at %d", n)
			}
			tr.origin[id] = it
		}
	}
	if n != len(rules) {
		return tr, fmt.Errorf("accounted for %d of %d source rules", n, len(rules))
	}
	return tr, nil
}

func (tr translationTrace) explain(src *firemon.Firewall, p oracle.Packet, vs, vt oracle.Verdict) string {
	if vs.Rule != nil && tr.byRule[vs.Rule].Fidelity != migrate.FidelityExact {
		return "source_not_exact"
	}
	if vs.Rule == nil {
		scope := firemon.ZoneScopeInter
		if p.From == p.To {
			scope = firemon.ZoneScopeIntra
		}
		if it, ok := tr.defaults[scope.String()]; ok && it.Fidelity != migrate.FidelityExact {
			return "default_not_exact"
		}
	}
	if vt.Rule != nil {
		if it, ok := tr.origin[vt.Rule.ID()]; ok && it.Fidelity != migrate.FidelityExact {
			return "target_not_exact"
		}
	}
	for _, r := range vt.Possible {
		if it, ok := tr.origin[r.ID()]; ok && it.Fidelity != migrate.FidelityExact {
			return "possible_not_exact"
		}
	}
	svc := p.Service()
	for _, r := range src.Rules() {
		if r == vs.Rule {
			break
		}
		if tr.byRule[r].Fidelity == migrate.FidelityExact || r.Ignored() || !r.Applies(p.From, p.To) || r.InactiveAt(at) {
			continue
		}
		b := r.Bound()
		if b.Src.Contains(p.Src) && b.Dst.Contains(p.Dst) && b.Service.ContainsSet(svc) {
			return "earlier_not_exact"
		}
	}
	return ""
}

func ruleID(r *firemon.SecurityRule) string {
	if r == nil {
		return ""
	}
	return r.ID()
}

// TestMigrateLoop_Corpus proves translations on every configuration of
// the private corpus; it prints aggregate counts only (TST-3).
func TestMigrateLoop_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, c corpusCounts) bool {
		if d.scoped {
			c["unsupported_scope"]++
			return true
		}
		same, explained, failures := migrateLoop(d, c)
		if same+explained == 0 {
			c["uncovered"]++
		}
		c["mismatches"] += len(failures)
		c["same"] += same
		c["explained"] += explained
		return len(failures) == 0
	})
}

func TestMigrateLoop_Fixtures(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"),
	} {
		d, ok := loadDevice(t, path)
		if !ok {
			t.Fatal("fixture not recognised")
		}
		compared, explained, failures := migrateLoop(d, corpusCounts{})
		t.Logf("same=%d explained=%d", compared, explained)
		for _, f := range failures {
			t.Error(f)
		}
		if compared == 0 {
			t.Error("nothing compared")
		}
	}
}

func TestRuleTraceDuplicateIDs(t *testing.T) {
	t.Parallel()
	a, b := &firemon.SecurityRule{}, &firemon.SecurityRule{}
	items := []migrate.Item{
		{Kind: migrate.ItemKindRule, Fidelity: migrate.FidelityApproximate, Target: []string{"first"}},
		{Kind: migrate.ItemKindRule, Fidelity: migrate.FidelityExact, Target: []string{"second"}},
	}
	rules := []*firemon.SecurityRule{a, b}
	tr, err := ruleTrace(rules, items)
	if err != nil || tr.byRule[a].Fidelity != migrate.FidelityApproximate || tr.byRule[b].Fidelity != migrate.FidelityExact {
		t.Fatal("duplicate source IDs collapsed")
	}
	items[1].Target = items[0].Target
	if _, err := ruleTrace(rules, items); err == nil {
		t.Fatal("ambiguous target accepted")
	}
}
