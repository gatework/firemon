package firemon

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/firemon/traffic"
)

// ErrInvalidConfig reports a configuration that cannot be compiled at all.
var ErrInvalidConfig = errors.New("firemon: invalid configuration")

// Firewall is a compiled, immutable firewall. It is safe for concurrent use.
type Firewall struct {
	cfg         *Config
	loc         *time.Location
	addresses   map[string]resolved[traffic.AddressSet]
	services    map[string]resolved[traffic.ServiceSet]
	zones       map[string]Zone
	interfaces  map[string]Interface
	tables      map[string]*RoutingTable
	rules       []*SecurityRule
	ruleByID    map[string]*SecurityRule // first rule of each ID
	nat         []*NATRule
	statics     []*StaticMapping
	pbr         []*PBRRule
	refs        func() References
	issues      []Issue
	fingerprint string
	// appClasses are the application book grouped by standard ports, most
	// specific first; appGroups the predefined groups, expanded.
	appClasses []appClass
	appGroups  map[string][]string
	appDisplay map[string]string // lowercase name -> spelling the rules use
}

// Compile resolves every reference in cfg and returns the evaluable
// firewall. cfg is copied; later changes to it do not affect the result.
// Unknown or unresolvable references do not fail compilation: they are
// reported by Issues and make the affected rules undecidable.
func Compile(cfg *Config) (*Firewall, error) {
	if cfg == nil || !cfg.Vendor.Valid() {
		return nil, fmt.Errorf("%w: unsupported vendor", ErrInvalidConfig)
	}
	cfg = cfg.Clone()
	fw := &Firewall{
		cfg:         cfg,
		fingerprint: fingerprint(cfg),
		loc:         cmp.Or(cfg.Location, time.UTC),
		zones:       make(map[string]Zone, len(cfg.Zones)),
		interfaces:  make(map[string]Interface, len(cfg.Interfaces)),
	}
	fw.indexNetwork()
	fw.appClasses = compileAppClasses(cfg.Applications)
	fw.appGroups = expandAppGroups(cfg.ApplicationGroups)
	fw.appDisplay = map[string]string{}
	res := newResolver(cfg)
	fw.compileObjects(res)
	fw.compileRules(res)
	fw.compileNAT(res)
	var issues []Issue
	fw.tables, issues = buildRoutingTables(cfg, fw.interfaces)
	fw.issues = append(fw.issues, issues...)
	fw.compilePolicyRoutes(res)
	fw.refs = sync.OnceValue(func() References { return buildReferences(cfg) })
	return fw, nil
}

// Vendor returns the device vendor.
func (fw *Firewall) Vendor() Vendor { return fw.cfg.Vendor }

// Hostname returns the device hostname.
func (fw *Firewall) Hostname() string { return fw.cfg.Hostname }

// VirtualSystem returns the non-default policy namespace, if present.
func (fw *Firewall) VirtualSystem() string { return fw.cfg.VirtualSystem }

// Semantics returns the vendor evaluation semantics.
func (fw *Firewall) Semantics() Semantics { return fw.cfg.Semantics }

// HAEnabled reports whether the configuration enables high availability.
func (fw *Firewall) HAEnabled() bool { return fw.cfg.HAEnabled }

// Location returns the device time zone.
func (fw *Firewall) Location() *time.Location { return fw.loc }

// Config returns a deep copy of the declarative configuration.
func (fw *Firewall) Config() *Config { return fw.cfg.Clone() }

// EvaluationGaps returns diagnostics that prevent proofs on this view.
func (fw *Firewall) EvaluationGaps() []Diagnostic {
	var out []Diagnostic
	for _, d := range fw.cfg.Diagnostics {
		if d.BlocksEvaluation() {
			out = append(out, d)
		}
	}
	return out
}

// Issues returns every construct that cannot be evaluated exactly, in
// declaration order.
func (fw *Firewall) Issues() []Issue { return slices.Clone(fw.issues) }

// Rules returns the security rules in evaluation order.
func (fw *Firewall) Rules() []*SecurityRule { return slices.Clone(fw.rules) }

// Rule returns the security rule with the given device ID.
func (fw *Firewall) Rule(id string) (*SecurityRule, bool) {
	r, ok := fw.ruleByID[id]
	return r, ok
}

// ApplicationPorts returns the default ports of an application, ignoring
// case; false when the application book does not know it.
func (fw *Firewall) ApplicationPorts(app string) (traffic.ServiceSet, bool) {
	return fw.cfg.Applications.Lookup(app)
}

// RuleGroups returns the rule groups in declaration order.
func (fw *Firewall) RuleGroups() []RuleGroup { return slices.Clone(fw.cfg.RuleGroups) }

// NATRules returns the dynamic NAT rules in declaration order.
func (fw *Firewall) NATRules() []*NATRule { return slices.Clone(fw.nat) }

// PolicyRoutes returns every policy routing entry in device order, including
// disabled entries and policies that have no ingress binding.
func (fw *Firewall) PolicyRoutes() []*PBRRule { return slices.Clone(fw.pbr) }

// NATRulesFor returns the rules that decide one side, in order.
func (fw *Firewall) NATRulesFor(side NATKind) []*NATRule {
	var out []*NATRule
	for _, n := range fw.nat {
		if n.Translates(side) {
			out = append(out, n)
		}
	}
	return out
}

// StaticMappings returns the static NAT mappings in declaration order.
func (fw *Firewall) StaticMappings() []*StaticMapping { return slices.Clone(fw.statics) }

// Bridges reports whether an interface is bound to a layer-2 zone
// (transparent mode): traffic through it is not located by routing. The
// predefined layer-2 zones alone do not count.
func (fw *Firewall) Bridges() bool {
	for _, i := range fw.cfg.Interfaces {
		if z, ok := fw.zones[i.Zone]; ok && z.Mode == ZoneModeLayer2 {
			return true
		}
	}
	return false
}

// ZoneInterfaceCount returns how many interfaces are bound to a zone.
func (fw *Firewall) ZoneInterfaceCount(zone string) int {
	n := 0
	for _, i := range fw.cfg.Interfaces {
		if i.Zone == zone {
			n++
		}
	}
	return n
}

// ZoneInterfaces returns the data-plane interfaces bound to zone in the
// selected virtual router, in configuration order.
func (fw *Firewall) ZoneInterfaces(zone, vr string) []string {
	var names []string
	for _, i := range fw.cfg.Interfaces {
		if !i.Management && i.Zone == zone && cmp.Or(i.VirtualRouter, fw.Semantics().DefaultVirtualRouter) == vr {
			names = append(names, i.Name)
		}
	}
	return names
}

// Zones returns the declared zones in device order.
func (fw *Firewall) Zones() []Zone { return slices.Clone(fw.cfg.Zones) }

// Interfaces returns an independent copy of the interfaces in device order.
func (fw *Firewall) Interfaces() []Interface { return cloneEach(fw.cfg.Interfaces, cloneInterface) }

// Zone returns the zone with the given name.
func (fw *Firewall) Zone(name string) (Zone, bool) {
	z, ok := fw.zones[name]
	return z, ok
}

// Interface returns the interface with the given name.
func (fw *Firewall) Interface(name string) (Interface, bool) {
	i, ok := fw.interfaces[name]
	return cloneInterface(i), ok
}

// RoutingTable returns the table of a virtual router.
func (fw *Firewall) RoutingTable(vr string) (*RoutingTable, bool) {
	t, ok := fw.tables[vr]
	return t, ok
}

// VirtualRouters returns the names of every routing table, sorted.
func (fw *Firewall) VirtualRouters() []string { return slices.Sorted(maps.Keys(fw.tables)) }

// Address returns the exact set of an address object or group. It reports
// false for unknown names and for objects that cannot be resolved exactly.
func (fw *Firewall) Address(name string) (traffic.AddressSet, bool) {
	r, ok := fw.addresses[name]
	return r.set, ok && r.exact()
}

// Service returns the exact set of a service object or group.
func (fw *Firewall) Service(name string) (traffic.ServiceSet, bool) {
	r, ok := fw.services[name]
	return r.set, ok && r.exact()
}

// Addresses yields every exactly resolvable address object and group with
// its set, ordered by name.
func (fw *Firewall) Addresses() iter.Seq2[string, traffic.AddressSet] {
	return exactObjects(fw.addresses)
}

// Services yields every exactly resolvable service object and group with
// its set, ordered by name.
func (fw *Firewall) Services() iter.Seq2[string, traffic.ServiceSet] {
	return exactObjects(fw.services)
}

func (fw *Firewall) indexNetwork() {
	for _, z := range fw.cfg.Zones {
		if _, dup := fw.zones[z.Name]; dup {
			fw.issue("zone "+z.Name, "declared more than once")
		}
		fw.zones[z.Name] = z
	}
	for _, i := range fw.cfg.Interfaces {
		if i.Zone != "" {
			if _, ok := fw.zones[i.Zone]; !ok {
				fw.issue("interface "+i.Name, "unknown zone "+quote(i.Zone))
			}
		}
		fw.interfaces[i.Name] = i
	}
}

func (fw *Firewall) compileObjects(res *resolver) {
	fw.addresses = make(map[string]resolved[traffic.AddressSet], len(res.addresses)+len(res.addressGroups))
	for _, a := range fw.cfg.Addresses {
		fw.addresses[a.Name] = res.address(a.Name)
		if onlyExclusions(a.Entries) {
			fw.issue("address "+a.Name, "only exclusions: read as every address except them")
		}
	}
	for _, g := range fw.cfg.AddressGroups {
		if _, dup := res.addresses[g.Name]; dup {
			fw.issue("address group "+g.Name, "name also used by an address object")
		}
		fw.addresses[g.Name] = res.address(g.Name)
	}
	fw.services = make(map[string]resolved[traffic.ServiceSet], len(res.services)+len(res.serviceGroups))
	for _, s := range fw.cfg.Services {
		fw.services[s.Name] = res.service(s.Name)
	}
	for _, g := range fw.cfg.ServiceGroups {
		fw.services[g.Name] = res.service(g.Name)
	}
}

func (fw *Firewall) compileRules(res *resolver) {
	schedules := make(map[string]*Schedule, len(fw.cfg.Schedules))
	for i := range fw.cfg.Schedules {
		schedules[fw.cfg.Schedules[i].Name] = &fw.cfg.Schedules[i]
	}
	fw.rules = make([]*SecurityRule, len(fw.cfg.Rules))
	fw.ruleByID = make(map[string]*SecurityRule, len(fw.cfg.Rules))
	seen := make(map[string]bool, len(fw.cfg.Rules))
	for i, spec := range fw.cfg.Rules {
		if seen[spec.ID] {
			fw.issue("rule "+spec.ID, "rule ID declared more than once")
		}
		seen[spec.ID] = true
		r := &SecurityRule{ruleIndex: i, spec: spec, loc: fw.loc}
		var certain bool
		r.match, r.bound, r.issues, r.destinationDomains, certain = ruleSpace(res, spec)
		apps := appIssues(spec)
		semantic := fw.ruleSemanticIssues(spec)
		r.issues = slices.Concat(r.issues, apps, semantic)
		r.certain = certain && len(apps) == 0 && len(semantic) == 0
		for _, a := range spec.Applications() {
			low := strings.ToLower(a)
			r.apps = append(r.apps, low)
			if _, ok := fw.appDisplay[low]; !ok {
				fw.appDisplay[low] = a
			}
		}
		r.appSet = slices.Clone(r.apps)
		for _, a := range r.apps {
			r.appSet = append(r.appSet, fw.appGroups[a]...)
		}
		slices.Sort(r.appSet)
		r.appSet = slices.Compact(r.appSet)
		if spec.Schedule != "" {
			r.schedule = schedules[spec.Schedule]
			switch {
			case r.schedule == nil:
				r.issues, r.certain = append(r.issues, Issue{Kind: IssueKindSchedule, Reason: "unknown schedule " + quote(spec.Schedule)}), false
			case r.schedule.Unsupported != "":
				r.issues, r.certain = append(r.issues, Issue{Kind: IssueKindSchedule, Reason: "unsupported schedule " + quote(spec.Schedule)}), false
			}
		}
		for _, z := range slices.Concat(spec.From, spec.To) {
			if _, ok := fw.zones[z]; !ok {
				r.issues, r.certain = append(r.issues, Issue{Kind: IssueKindZone, Reason: "unknown zone " + quote(z)}), false
			}
		}
		r.issues = slices.Compact(r.issues)
		if spec.Incomplete != "" {
			// The device ignores the rule, so its match is exact: nothing.
			r.issues = nil
			fw.issues = append(fw.issues, Issue{Kind: IssueKindConfig, Object: "rule " + spec.ID, Reason: "incomplete, never matches: " + spec.Incomplete})
		}
		for _, is := range r.issues {
			fw.issues = append(fw.issues, Issue{Kind: is.Kind, Object: "rule " + spec.ID, Reason: is.Reason})
		}
		fw.rules[i] = r
		if _, dup := fw.ruleByID[spec.ID]; !dup {
			fw.ruleByID[spec.ID] = r
		}
	}
}

// ruleSpace resolves a rule's operands into its exact match space, an
// upper bound of what it can match, and the reasons the match is inexact.
func ruleSpace(res *resolver, spec SecurityRuleSpec) (match, bound traffic.Space, issues []Issue, domains destinationDomains, certain bool) {
	src, dst := res.selector(spec.Source), res.selector(spec.Destination)
	svc := res.serviceList(spec.Services)
	if len(spec.ServiceEntries) > 0 {
		if len(spec.Services) == 0 {
			svc.set = traffic.ServiceSet{}
		}
		for _, e := range spec.ServiceEntries {
			svc.set = svc.set.Union(e.Set())
		}
	}
	if spec.NegateSource {
		src.set = traffic.AnyAddress().Subtract(src.set)
	}
	if spec.NegateDestination {
		dst.set = traffic.AnyAddress().Subtract(dst.set)
	}
	match = traffic.Space{Src: src.set, Dst: dst.set, Service: svc.set}
	bound = match
	if !src.exact() {
		bound.Src = traffic.AnyAddress()
	}
	if !dst.exact() {
		bound.Dst = traffic.AnyAddress()
	}
	if !svc.exact() || spec.DefaultPorts {
		bound.Service = traffic.AnyService()
	}
	issues = slices.Concat(
		issuesOf(IssueKindObject, src.problems), issuesOf(IssueKindDomain, src.domainProblems),
		issuesOf(IssueKindObject, dst.problems), issuesOf(IssueKindObject, svc.problems),
		conditionIssues(spec.Conditions))
	// match is certainly matched when every dimension only understates the
	// true set and no other criterion narrows the rule. A negated inexact
	// dimension turns an understatement into an overstatement.
	certain = !src.overstated && !dst.overstated && !svc.overstated && len(Criteria(spec.Conditions)) == 0 &&
		!spec.DefaultPorts && (!spec.NegateSource || src.exact()) && (!spec.NegateDestination || dst.exact())
	domains = resolvedDomains(dst, spec.NegateDestination)
	if spec.NegateDestination && len(dst.domains) > 0 {
		// A negated domain cannot be matched by name either.
		return match, bound, append(issues, issuesOf(IssueKindDomain, dst.domainProblems)...), domains, certain
	}
	return match, bound, append(issues, issuesOf(IssueKindDestinationDomain, dst.domainProblems)...), domains, certain
}

// appIssues are the reasons application matching makes a rule inexact for
// targets that do not name an application.
func appIssues(spec SecurityRuleSpec) []Issue {
	var out []Issue
	if apps := spec.Applications(); len(apps) > 0 {
		out = append(out, Issue{Kind: IssueKindApplication, Reason: "application match " + strings.Join(apps, ",")})
	}
	if spec.DefaultPorts {
		out = append(out, Issue{Kind: IssueKindApplication, Reason: "application-default service"})
	}
	return out
}

func (fw *Firewall) ruleSemanticIssues(spec SecurityRuleSpec) []Issue {
	if spec.Action != ActionPermit && spec.Action != ActionDeny {
		return []Issue{{Kind: IssueKindAction, Reason: "unknown action"}}
	}
	return nil
}

func (fw *Firewall) compileNAT(res *resolver) {
	for _, spec := range fw.cfg.NATRules {
		if fw.Semantics().NATOrder == NATOrderSeparate {
			spec.VirtualRouter = fw.Semantics().NATTableRouter(spec.VirtualRouter)
		}
		n := &NATRule{spec: spec}
		src, dst := res.selector(spec.Source), res.selector(spec.Destination)
		svc := res.serviceList(spec.Services)
		n.match = traffic.Space{Src: src.set, Dst: dst.set, Service: svc.set}
		n.bound = n.match
		if !src.exact() {
			n.bound.Src = traffic.AnyAddress()
		}
		if !dst.exact() {
			n.bound.Dst = traffic.AnyAddress()
		}
		if !svc.exact() {
			n.bound.Service = traffic.AnyService()
		}
		n.issues = slices.Concat(src.allProblems(), dst.allProblems(), svc.allProblems(), Criteria(spec.Conditions))
		n.src, n.issues = fw.translation(res, spec.TranslatedSource, n.issues)
		n.dst, n.issues = fw.translation(res, spec.TranslatedDestination, n.issues)
		if spec.TranslatedSource.StaticIP {
			n.srcMap, n.issues = staticTranslation(res.operands(spec.Source).set, n.src, n.issues)
		}
		if spec.TranslatedDestination.StaticIP {
			if _, host := n.dst.Single(); !host && !n.dst.IsEmpty() {
				n.dstMap, n.issues = staticTranslation(n.dst, res.operands(spec.Destination).set, n.issues)
			}
		}
		if spec.TranslatedSource.Mode == TranslationModeUnset && spec.TranslatedDestination.Mode == TranslationModeUnset {
			n.issues = append(n.issues, "no translation")
		}
		for _, reason := range n.issues {
			fw.issue("nat "+spec.ID, reason)
		}
		fw.nat = append(fw.nat, n)
	}
	for _, spec := range fw.cfg.StaticMappings {
		if fw.Semantics().NATOrder == NATOrderSeparate {
			spec.VirtualRouter = fw.Semantics().NATTableRouter(spec.VirtualRouter)
		}
		inside, outside := res.operands([]AddressRef{spec.Real}), res.operands([]AddressRef{spec.Mapped})
		m := &StaticMapping{spec: spec, real: inside.set, mapped: outside.set,
			realUnknown: !inside.exact(), mappedUnknown: !outside.exact(), issues: slices.Concat(inside.allProblems(), outside.allProblems())}
		if m.Decidable() && !sameSize(m.real, m.mapped) {
			m.issues = append(m.issues, "real and mapped addresses differ in size or are not contiguous")
		}
		for _, reason := range m.issues {
			fw.issue("static nat "+spec.ID, reason)
		}
		fw.statics = append(fw.statics, m)
	}
	fw.numberNATRules()
}

func staticTranslation(internal, mapped traffic.AddressSet, issues []string) (*StaticMapping, []string) {
	if !sameSize(internal, mapped) {
		return nil, append(issues, "real and mapped addresses differ in size or are not contiguous")
	}
	return &StaticMapping{real: internal, mapped: mapped}, issues
}

// numberNATRules gives each mapping its physical position, including disabled
// rules. Separate tables restart for each router and kind of NAT.
func (fw *Firewall) numberNATRules() {
	if fw.Semantics().NATOrder == NATOrderSingle {
		fw.numberSingleNATList()
		return
	}
	type table struct {
		router string
		side   NATKind // unset is the static table
	}
	counts := make(map[table]int)
	for _, n := range fw.nat {
		key := table{fw.Semantics().NATTableRouter(n.spec.VirtualRouter), n.spec.TableSide()}
		n.ruleIndex = counts[key]
		counts[key]++
	}
	for _, m := range fw.statics {
		key := table{fw.Semantics().NATTableRouter(m.spec.VirtualRouter), NATKindUnset}
		m.ruleIndex = counts[key]
		counts[key]++
	}
}

func (fw *Firewall) numberSingleNATList() {
	type row struct {
		precedence int
		ruleIndex  *int
		reverse    *int
	}
	rows := make([]row, 0, len(fw.nat)+len(fw.statics))
	byID := make(map[string]int, len(fw.nat))
	for _, n := range fw.nat {
		byID[n.spec.ID] = len(rows)
		rows = append(rows, row{precedence: n.spec.Precedence, ruleIndex: &n.ruleIndex})
	}
	for _, m := range fw.statics {
		// PAN-OS exposes the reverse translation of a bidirectional rule
		// at the very same position as its outbound declaration.
		if i, ok := byID[m.spec.ID]; m.spec.InboundOnly && ok && m.spec.Precedence == rows[i].precedence {
			rows[i].reverse = &m.ruleIndex
			continue
		}
		rows = append(rows, row{precedence: m.spec.Precedence, ruleIndex: &m.ruleIndex})
	}
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.precedence, b.precedence) })
	for i, row := range rows {
		*row.ruleIndex = i
		if row.reverse != nil {
			*row.reverse = i
		}
	}
}

func (fw *Firewall) translation(res *resolver, t Translation, issues []string) (traffic.AddressSet, []string) {
	switch t.Mode {
	case TranslationModeNone:
		return traffic.AddressSet{}, issues
	case TranslationModeAddress:
		r := res.operands(t.Addresses)
		return r.set, append(issues, r.allProblems()...)
	case TranslationModeInterface:
		if t.Interface == "" {
			return traffic.AddressSet{}, issues // the egress interface, known only per packet
		}
		out := fw.interfaces[t.Interface].HostAddresses()
		if out.IsEmpty() {
			issues = append(issues, "interface "+quote(t.Interface)+" has no address")
		}
		return out, issues
	case TranslationModeUnset:
		return traffic.AddressSet{}, issues
	default:
		return traffic.AddressSet{}, append(issues, "unknown translation mode")
	}
}

func (fw *Firewall) issue(object, reason string) {
	fw.issues = append(fw.issues, Issue{Kind: IssueKindConfig, Object: object, Reason: reason})
}

func exactObjects[T any](objects map[string]resolved[T]) iter.Seq2[string, T] {
	return func(yield func(string, T) bool) {
		for _, name := range slices.Sorted(maps.Keys(objects)) {
			if r := objects[name]; r.exact() && !yield(name, r.set) {
				return
			}
		}
	}
}
