package access

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Status classifies the access control result on one firewall.
type Status uint8

// Statuses, from best to worst for the requester.
const (
	StatusUnset Status = iota
	// StatusFullMatch: existing rules permit all of the request.
	StatusFullMatch
	// StatusPartialMatch: existing rules permit part of the request.
	StatusPartialMatch
	// StatusNeedNew: nothing permits the request and no rule blocks it.
	StatusNeedNew
	// StatusBlocked: specific deny rules block (part of) the request.
	StatusBlocked
	// StatusIndeterminate: rules that cannot be evaluated offline decide
	// part of the request.
	StatusIndeterminate
)

// String returns the status name used in JSON output.
func (s Status) String() string {
	switch s {
	case StatusUnset:
		return "no-firewall" // the request crosses no firewall of the inventory
	case StatusFullMatch:
		return "full-match"
	case StatusPartialMatch:
		return "partial-match"
	case StatusNeedNew:
		return "need-new"
	case StatusBlocked:
		return "blocked"
	case StatusIndeterminate:
		return "indeterminate"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// NoFirewallTraversal reports a request that crosses no firewall because both ends
// sit in the same zone of the firewalls they reach: no rule is involved.
// Ends no firewall claims are not settled: the inventory may miss them.
func (r Assessment) NoFirewallTraversal() bool {
	return len(r.PendingScopes) == 0 && len(r.CoverageGaps) == 0 && len(r.MissingConfigurations) == 0 && r.Status == StatusUnset && (len(r.Inside) > 0 || r.SameEndpoint()) && r.Excluded.Src == "" && r.Excluded.Dst == "" &&
		len(r.ZonesNeeded) == 0 && len(r.Ambiguous) == 0 && len(r.UnlocatedDomains) == 0
}

// SameEndpoint reports a ticket with one host as both ends and no network flow.
func (r Assessment) SameEndpoint() bool {
	return len(r.Flows) == 1 && r.Flows[0].InputIssue == "same_endpoint"
}

// Assessment is the answer to one request.
type Assessment struct {
	Request      query.Request           `json:"request"`
	TargetKind   string                  `json:"target_kind"`
	CoverageGaps []inventory.CoverageGap `json:"coverage_gaps,omitempty"`
	EvaluatedAt  time.Time               `json:"evaluated_at,omitzero"`
	// Verdict is the current decision for the requested traffic. Disposition
	// separately states whether the complete ticket needs a change or review.
	Verdict               query.Verdict       `json:"verdict"`
	Disposition           Disposition         `json:"disposition"`
	NeedsReview           bool                `json:"needs_review"`
	ReviewReason          ReviewIssue         `json:"review_issue,omitzero"`
	BridgeChecks          []BridgePolicyCheck `json:"bridge_policy_checks,omitempty"`
	MissingConfigurations []string            `json:"missing_configurations,omitempty"`
	// Trace preserves the located forwarding and policy evidence for further analysis.
	Trace inventory.Trace `json:"-"`

	PendingScopes    []Scope       `json:"pending_scopes,omitempty"`
	Resolutions      []Resolution  `json:"resolutions,omitempty"`
	Notes            []intake.Note `json:"notes,omitempty"`
	Excluded         Excluded      `json:"excluded"`
	SharedProtection []string      `json:"shared_protection,omitempty"`
	Ambiguous        []string      `json:"ambiguous,omitempty"`
	// ZonesNeeded lists firewalls with layer-2 zones the request did not
	// name zones for.
	ZonesNeeded      []string              `json:"zones_needed,omitempty"`
	ZoneGaps         []inventory.ZoneGap   `json:"zone_gaps,omitempty"`
	UnlocatedDomains []inventory.DomainGap `json:"unlocated_domains,omitempty"`
	// Inside is traffic that stays on one side of a firewall.
	Inside    []Inside   `json:"inside,omitempty"`
	Firewalls []Firewall `json:"firewalls"`
	// Flows follow each source and destination item of the request through
	// the firewalls it crosses; filled by the caller with Flows.
	Flows      []Flow      `json:"flows,omitempty"`
	FlowMatrix *FlowMatrix `json:"flow_matrix,omitempty"`
	// Premises are the assumptions the result rests on, over every firewall.
	Premises []Premise `json:"premises,omitempty"`
	// Devices group the result by firewall, in the order flows cross them;
	// set with Flows by WithFlows.
	Devices []DeviceView `json:"devices,omitempty"`
	// Status is the worst status over the firewalls.
	Status Status `json:"status"`
}

// Excluded lists the traffic no firewall owns on either end.
type Excluded struct {
	Src string `json:"src,omitempty"`
	Dst string `json:"dst,omitempty"`
}

// Firewall is the result on one cluster.
type Firewall struct {
	ChangeScopes []Scope `json:"change_scopes,omitempty"`
	// Cluster is the inventory lookup key, including the member name for a standalone firewall.
	Cluster         string           `json:"-"`
	ClusterID       string           `json:"cluster_id,omitempty"`
	EvaluatedMember inventory.Device `json:"evaluated_member"`
	Members         []string         `json:"members"`
	// Devices name the members, the evaluated one first.
	Devices   []inventory.Device  `json:"devices,omitempty"`
	Ownership inventory.Ownership `json:"ownership"`
	// Basis says which ends of the request fall in networks the firewall
	// owns: why the request reaches it.
	Basis         []Basis        `json:"basis,omitempty"`
	ZoneConflicts []ZoneConflict `json:"zone_conflicts,omitempty"`
	Paths         []Path         `json:"paths"`
	// FlowCounts count the request's flows by what this firewall does to
	// them; set by AttachFlows.
	FlowCounts FlowCounts `json:"flow_counts,omitzero"`
	// ZonePairs summarize the decisions by zone pair.
	ZonePairs []ZonePair `json:"zone_pairs,omitempty"`
	Status    Status     `json:"status"`
	Permitted []Hit      `json:"permitted,omitempty"`
	Blocked   []Hit      `json:"blocked,omitempty"`
	Undecided []Hit      `json:"undecided,omitempty"`
	// UndecidedTraffic is the traffic the undecided rules may decide.
	UndecidedTraffic string `json:"undecided_traffic,omitempty"`
	// Otherwise are the rules (or the default action) that decide the
	// undecided traffic when the undecided rules do not match.
	Otherwise []Hit  `json:"otherwise,omitempty"`
	Remaining string `json:"remaining,omitempty"`
	// Defaulted is the traffic no rule decides: the default action denies it.
	Defaulted string `json:"defaulted,omitempty"`
	// Unrouted is the destination part the firewall has no route for.
	Unrouted string `json:"unrouted,omitempty"`
	// ForwardingIssue describes the inventory evidence that stopped the trace.
	ForwardingIssue string `json:"forwarding_issue,omitempty"`
	// Incomplete reports a cut-short evaluation.
	Incomplete  bool        `json:"incomplete,omitempty"`
	ZonesNeeded bool        `json:"zones_needed,omitempty"`
	Candidates  []Candidate `json:"candidates,omitempty"`
	// Rules are the definitions of the rules that decide the request,
	// objects expanded, for comparing with the device.
	Rules []RuleDetail `json:"rules,omitempty"`
	// Artifact names the reviewed deployment file when the caller exports a plan.
	Artifact string       `json:"artifact,omitempty"`
	Plan     *design.Plan `json:"plan,omitempty"`
	// Planned are the rules the plan adds or modifies, in full.
	Planned []PlannedRule `json:"planned,omitempty"`
	// Risks grade what the plan opens and the denies it bypasses.
	Risks []design.Risk `json:"risks,omitempty"`
	// Scripts contains the verified change and rollback for this physical member.
	// Candidate is verified on this member, but its presence on the path is unresolved.
	Candidate *design.Script  `json:"candidate_script,omitempty"`
	Scripts   []design.Script `json:"scripts,omitempty"`
	// ScriptTicketLines identifies the CSV rows whose changes form the single
	// batch script. It is attached to the first contributing row for the member.
	ScriptTicketLines []int `json:"script_ticket_lines,omitempty"`
}

// Basis is one end of the request a firewall owns.
type Basis struct {
	Source        bool                `json:"source"`
	VirtualRouter string              `json:"virtual_router,omitempty"`
	Addresses     string              `json:"addresses"`
	Zone          string              `json:"zone,omitempty"`
	Networks      []string            `json:"networks,omitempty"`
	Ownership     inventory.Ownership `json:"ownership"`
}

// ZoneConflict shows which original packets have conflicting inventory
// and device routing evidence on one side of the firewall.
type ZoneConflict struct {
	Domain             string `json:"domain,omitempty"`
	Source             bool   `json:"source"`
	Traffic            string `json:"traffic"`
	VirtualRouter      string `json:"virtual_router"`
	BoundZone          string `json:"bound_zone"`
	RouteZone          string `json:"route_zone,omitempty"`
	Interface          string `json:"interface,omitempty"`
	OtherBoundZone     string `json:"other_bound_zone,omitempty"`
	OtherVirtualRouter string `json:"other_virtual_router,omitempty"`
	UnknownZone        bool   `json:"unknown_zone,omitempty"`
	UnselectedVR       bool   `json:"unselected_virtual_router,omitempty"`
}

// Path summarizes one path through a firewall.
type Path struct {
	VirtualRouter       string `json:"virtual_router,omitempty"`
	EgressVirtualRouter string `json:"egress_virtual_router,omitempty"`
	From                string `json:"from"`
	To                  string `json:"to"`
	Ingress             string `json:"ingress,omitempty"`
	Egress              string `json:"egress,omitempty"`
	Domain              string `json:"domain,omitempty"`
	Application         string `json:"application,omitempty"`
	// Applications are those matched against rules; AppInferred that they
	// were inferred from the ports, AppUnidentified that the ports belong
	// to no standard application.
	Applications    []string          `json:"applications,omitempty"`
	AppInferred     bool              `json:"app_inferred,omitempty"`
	AppUnidentified bool              `json:"app_unidentified,omitempty"`
	PolicyRoute     string            `json:"policy_route,omitempty"`
	Conditions      []query.Condition `json:"conditions,omitempty"`
	DomainMatches   []DomainMatch     `json:"domain_matches,omitempty"`
	// ConditionalHits identify the first matching rules for the portions of
	// traffic decided on this policy-routing branch.
	ConditionalHits []PathHit      `json:"conditional_hits,omitempty"`
	NAT             []NAT          `json:"nat,omitempty"`
	NATSkipped      []query.NATRef `json:"nat_skipped,omitempty"`
	// AppPorts explains exclusions proven by an application-default service.
	AppPorts []AppPorts    `json:"app_ports,omitempty"`
	Verdict  query.Verdict `json:"verdict"`
}

// DomainMatch identifies the configured destination pattern on this path.
type DomainMatch struct {
	RuleNumber int      `json:"rule_number,omitempty"`
	RuleID     string   `json:"rule_id"`
	Patterns   []string `json:"patterns"`
}

// PathHit gives the deciding rule if earlier unresolved rules do not match.
type PathHit struct {
	RuleNumber      int                 `json:"rule_number,omitempty"`
	RuleID          string              `json:"rule_id"`
	Traffic         string              `json:"traffic"`
	Earlier         []string            `json:"earlier_possible_rules,omitempty"`
	EarlierDenies   []string            `json:"earlier_deny_rules,omitempty"`
	EarlierCriteria map[string][]string `json:"earlier_configured_criteria,omitempty"`
}

// AppPorts identifies the application-default rule and its known ports.
type AppPorts struct {
	RuleNumber   int      `json:"rule_number,omitempty"`
	RuleID       string   `json:"rule_id"`
	Name         string   `json:"name,omitempty"`
	Applications []string `json:"applications"`
	Ports        string   `json:"ports"`
}

// NAT records a translation, exemption or possible match on a path.
type NAT struct {
	// VirtualRouter identifies the physical NAT table when IDs are local.
	VirtualRouter string          `json:"virtual_router,omitempty"`
	Side          firemon.NATKind `json:"side"`
	RuleID        string          `json:"rule_id"`
	Static        bool            `json:"static,omitempty"`
	Translated    string          `json:"translated,omitempty"`
	Exempt        bool            `json:"exempt,omitempty"`
	// RuleNumber is the one-based position in the physical NAT table, or zero
	// for an uncertain entry.
	RuleNumber int    `json:"rule_number,omitempty"`
	Traffic    string `json:"traffic,omitempty"`
	Uncertain  bool   `json:"uncertain,omitempty"`
}

// Hit is a rule and the part of the request it decides.
type Hit struct {
	RuleNumber int      `json:"rule_number,omitempty"`
	RuleID     string   `json:"rule_id"`
	Name       string   `json:"name,omitempty"`
	Traffic    string   `json:"traffic"`
	Reasons    []string `json:"reasons,omitempty"`
	// Action is what an undecided rule would do if it matched.
	Action firemon.Action `json:"action,omitzero"`
	// Final is the outcome the rule (or the default action) gives, for
	// the rules that decide traffic when undecidable rules do not match.
	Final query.Outcome `json:"final,omitzero"`
}

// Build assembles the report. fws maps clusters to the evaluated firewall,
// for candidate analysis; plans are optional.
func Build(notes []intake.Note, t inventory.Trace, fws map[string]*firemon.Firewall, plans []inventory.ClusterPlan) Assessment {
	r := Assessment{TargetKind: "device", Verdict: t.Verdict, Trace: t, CoverageGaps: slices.Clone(t.CoverageGaps), Notes: notes, Ambiguous: t.Ambiguous, SharedProtection: t.SharedProtection, ZonesNeeded: t.ZonesNeeded, ZoneGaps: t.ZoneGaps, UnlocatedDomains: t.UnlocatedDomains, Firewalls: []Firewall{}}
	for _, in := range t.Inside {
		dst := in.Domain
		if dst == "" {
			dst = in.Dst.String()
		}
		r.Inside = append(r.Inside, Inside{Cluster: in.Cluster, Zone: in.Zone, Traffic: in.Src.String() + " -> " + dst})
	}
	if !t.Excluded.Src.IsEmpty() {
		r.Excluded.Src = t.Excluded.Src.String()
	}
	if !t.Excluded.Dst.IsEmpty() {
		r.Excluded.Dst = t.Excluded.Dst.String()
	}
	for _, c := range t.Crossings {
		f := firewallReport(c)
		f.ZonePairs = zonePairs(c)
		for _, pr := range premisesOf(c) {
			if fw := fws[c.Cluster]; fw != nil {
				for i, a := range pr.Applications {
					pr.Applications[i] = fw.ApplicationDisplay(a)
				}
			}
			r.Premises = mergePremise(r.Premises, pr)
		}
		f.Plan = planFor(plans, c.Cluster)
		previewPlan(&f, fws[c.Cluster])
		f.Status = max(f.Status, natStatus(f.Plan))
		f.Rules = details(fws[c.Cluster], decidingRules(f), decidedSpaces(c))
		if fw := fws[c.Cluster]; fw != nil && f.Status != StatusFullMatch && f.Status != StatusUnset {
			f.Candidates = candidates(fw, c.Paths, f.Plan)
		}
		r.Firewalls = append(r.Firewalls, f)
		r.Status = max(r.Status, f.Status)
	}
	for _, c := range t.BridgeAssumed {
		r.Premises = append(r.Premises, Premise{Kinds: []string{PremiseBridge}, Cluster: c})
	}
	if len(r.ZonesNeeded) > 0 || len(r.UnlocatedDomains) > 0 {
		// A firewall the request may cross could not be evaluated.
		r.Status = max(r.Status, StatusIndeterminate)
	}
	return r
}

// decidedSpaces bounds, per rule, the traffic it decides on the crossing.
func decidedSpaces(c inventory.Crossing) map[string]traffic.Space {
	spaces := map[string][]traffic.Space{} // bounded only: overlaps do not matter
	for _, p := range c.Paths {
		for _, d := range p.Decisions {
			if d.Rule != nil {
				spaces[d.Rule.ID()] = append(spaces[d.Rule.ID()], d.Space.Spaces()...)
			}
		}
	}
	out := make(map[string]traffic.Space, len(spaces))
	for id, ss := range spaces {
		out[id] = bounds(ss)
	}
	return out
}

// bounds is the smallest space holding every space, which may overlap.
func bounds(spaces []traffic.Space) traffic.Space {
	srcs, dsts := make([]traffic.AddressSet, len(spaces)), make([]traffic.AddressSet, len(spaces))
	var box traffic.Space
	for i, s := range spaces {
		srcs[i], dsts[i] = s.Src, s.Dst
		box.Service = box.Service.Union(s.Service)
	}
	box.Src, box.Dst = traffic.UnionAll(srcs...), traffic.UnionAll(dsts...)
	return box
}

// decidingRules are the rules that decide part of the request: they
// permit or block it, or decide it when undecidable rules do not match.
func decidingRules(f Firewall) []string {
	var out []string
	for _, hs := range [][]Hit{f.Permitted, f.Blocked, f.Undecided, f.Otherwise} {
		for _, h := range hs {
			if h.HasRule() && !slices.Contains(out, h.RuleID) {
				out = append(out, h.RuleID)
			}
		}
	}
	return out
}

func planFor(plans []inventory.ClusterPlan, cluster string) *design.Plan {
	for _, p := range plans {
		if p.Cluster == cluster {
			return p.Plan
		}
	}
	return nil
}

// firewallReport classifies one crossing.
func firewallReport(c inventory.Crossing) Firewall {
	f := Firewall{
		Cluster: c.Cluster, ClusterID: c.ClusterID, EvaluatedMember: c.EvaluatedMember(), Members: c.Members, Devices: c.Devices, Ownership: c.Ownership,
		ForwardingIssue: c.ForwardingIssue, Incomplete: c.Incomplete, ZonesNeeded: len(c.ZoneGaps) > 0,
	}
	for _, b := range c.Basis {
		f.Basis = append(f.Basis, Basis{Source: b.Source, Addresses: b.Addresses.String(), Zone: b.Zone, Networks: b.Networks, Ownership: b.Ownership, VirtualRouter: b.VirtualRouter})
	}
	for _, z := range c.ZoneConflicts {
		f.ZoneConflicts = append(f.ZoneConflicts, ZoneConflict{Domain: z.Domain, Source: z.Source, Traffic: z.Space.String(),
			VirtualRouter: z.VirtualRouter, BoundZone: z.BoundZone, RouteZone: z.RouteZone, Interface: z.Interface, OtherBoundZone: z.OtherBoundZone, OtherVirtualRouter: z.OtherVirtualRouter, UnknownZone: z.UnknownZone, UnselectedVR: z.UnselectedVR})
	}
	if !c.Unrouted.IsEmpty() {
		f.Unrouted = c.Unrouted.String()
	}
	// Only whether anything is permitted or undecided matters: those are
	// not accumulated. Denied and defaulted traffic is gathered as spaces
	// and written once: merging regions piece by piece is quadratic, and a
	// wide request has thousands of pieces.
	var blocked, deflt []traffic.Space
	var permitted, unknown bool
	var permittedRules, blockedRules, possibleRules, fallbackRules ruleMatches
	var undecidedTraffic []pathTraffic
	for _, p := range c.Paths {
		f.Paths = append(f.Paths, pathSummary(p))
		for _, d := range p.Decisions {
			switch d.Outcome {
			case query.OutcomePermit:
				permitted = permitted || !d.Space.IsEmpty()
				permittedRules.record(d.Rule, p, d.Space, query.OutcomeUnset)
			case query.OutcomeDeny:
				blocked = append(blocked, d.Space.Spaces()...)
				blockedRules.record(d.Rule, p, d.Space, query.OutcomeUnset)
			case query.OutcomeDefault:
				deflt = append(deflt, d.Space.Spaces()...)
			case query.OutcomeUnknown:
				unknown = unknown || !d.Space.IsEmpty()
				undecidedTraffic = append(undecidedTraffic, trafficOnPath(d.Space, p))
				// Only the rules that would change the outcome matter: a
				// deny that might match first cannot block traffic that is
				// denied anyway.
				for _, pr := range d.Deciders() {
					match := possibleRules.record(pr, p, traffic.Region{}, query.OutcomeUnset)
					match.Action = pr.Action()
					match.Reasons = summarize(pr.Issues())
				}
				if len(d.Possible) == 0 {
					possibleRules.record(nil, p, traffic.Region{}, query.OutcomeUnset).Reasons = []string{"nat"}
				}
				fallbackRules.record(d.Rule, p, d.Space, d.FallbackOutcome)
			case query.OutcomeUnset:
			}
		}
	}
	f.Permitted, f.Blocked = permittedRules.hits(), blockedRules.hits()
	f.Undecided, f.Otherwise = possibleRules.hits(), fallbackRules.hits()
	f.UndecidedTraffic = describeAll(undecidedTraffic)
	if len(deflt) > 0 {
		f.Defaulted = boundedText(deflt)
	}
	if rest := slices.Concat(blocked, deflt); len(rest) > 0 {
		f.Remaining = boundedText(rest)
	}
	f.Status = classify(permitted, len(blocked) > 0, len(deflt) > 0 || f.Unrouted != "", unknown || c.Incomplete || len(f.ZoneConflicts) > 0)
	if f.Incomplete || f.ZonesNeeded || len(f.ZoneConflicts) > 0 {
		f.Status = StatusIndeterminate
	}
	return f
}

// describeAll merges the regions of each path and writes them, using the
// domain name on unresolved domain paths.
func describeAll(partsByPath []pathTraffic) string {
	var parts []string
	var plain []traffic.Space // the regions of several paths overlap
	for _, x := range partsByPath {
		if x.unresolvedDomain != "" {
			parts = append(parts, x.String())
			continue
		}
		plain = append(plain, x.region.Spaces()...)
	}
	if len(plain) > 0 {
		parts = append([]string{compactSpaces(plain)}, parts...)
	}
	return strings.Join(slices.Compact(parts), "; ")
}

// maxListedSpaces bounds the pieces a traffic description merges and lists.
const maxListedSpaces = 32

// compactSpaces writes the union of spaces that may overlap: one box when
// the box is exactly their union, which is the common case, without
// merging them first; the merged region otherwise.
func compactSpaces(spaces []traffic.Space) string {
	// Paths of several zone pairs often decide the very same space.
	seen := map[string]bool{}
	spaces = slices.DeleteFunc(slices.Clone(spaces), func(s traffic.Space) bool {
		key := s.String()
		if seen[key] {
			return true
		}
		seen[key] = true
		return false
	})
	box := bounds(spaces)
	if slices.ContainsFunc(spaces, func(s traffic.Space) bool { return s.ContainsSpace(box) }) {
		return box.String()
	}
	if len(spaces) > maxListedSpaces {
		// Thousands of pieces read as noise and cost quadratic time to
		// merge: say they lie within the box, which is exact, and how many.
		return "part of " + box.String() + " (" + strconv.Itoa(len(spaces)) + " pieces)"
	}
	rest := traffic.NewRegion(box)
	for _, s := range spaces {
		if rest = rest.Subtract(s); rest.IsEmpty() {
			return box.String()
		}
	}
	return traffic.NewRegion(spaces...).String()
}

// maxTrafficText bounds a traffic description: longer ones are written as
// the box holding them and how many pieces it has, as compactSpaces does
// for many pieces.
const maxTrafficText = 240

// boundedText writes spaces within maxTrafficText: longer descriptions
// are written as the hull of their addresses and ports with the number of
// pieces, which the CLI reads as "中的部分流量（共 N 段）".
func boundedText(spaces []traffic.Space) string {
	if len(spaces) > 4*maxListedSpaces {
		// Too many to list: their hull and count, without merging them.
		return hullOf(spaces)
	}
	text := compactSpaces(spaces)
	if len(text) <= maxTrafficText {
		return text
	}
	box := bounds(spaces)
	return "part of " + hullText(box.Src) + " -> " + hullText(box.Dst) + " " + serviceHull(box.Service) +
		" (" + strconv.Itoa(len(spaces)) + " pieces)"
}

// hullText writes the smallest address range holding s, per family.
func hullText(s traffic.AddressSet) string {
	if text := s.String(); len(text) <= maxTrafficText/4 {
		return text
	}
	var parts []string
	for _, fam := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		rs := s.Intersect(fam).Ranges()
		if len(rs) == 0 {
			continue
		}
		parts = append(parts, rs[0].From().String()+"-"+rs[len(rs)-1].To().String())
	}
	return strings.Join(parts, ",")
}

// serviceHull writes, per protocol, the destination port range holding s.
func serviceHull(s traffic.ServiceSet) string {
	if text := s.String(); len(text) <= maxTrafficText/4 {
		return text
	}
	type span struct{ lo, hi uint16 }
	spans := map[traffic.Protocol]*span{}
	var order []traffic.Protocol
	for r := range s.All() {
		for p := int(r.ProtocolLow); p <= int(r.ProtocolHigh); p++ {
			proto := traffic.Protocol(p)
			sp, ok := spans[proto]
			if !ok {
				sp = &span{lo: r.Dst.Low, hi: r.Dst.High}
				spans[proto], order = sp, append(order, proto)
			}
			sp.lo, sp.hi = min(sp.lo, r.Dst.Low), max(sp.hi, r.Dst.High)
		}
	}
	if len(order) > 4 {
		return "any"
	}
	var parts []string
	for _, p := range order {
		parts = append(parts, traffic.PortService(p, traffic.PortRange{Low: spans[p].lo, High: spans[p].hi}).String())
	}
	return strings.Join(parts, ",")
}

// compact writes a region as one box when that box holds exactly the
// region, which is the common case after merging pieces.
func compact(r traffic.Region) string {
	b := r.Bounds()
	if traffic.NewRegion(b).SubtractRegion(r).IsEmpty() {
		return b.String()
	}
	return r.String()
}

// summarize shortens a rule's issues into its kinds.
func summarize(issues []firemon.Issue) []string {
	var out []string
	for _, i := range issues {
		kind := issueLabel(i.Kind)
		if !slices.Contains(out, kind) {
			out = append(out, kind)
		}
	}
	return out
}

// issueLabel groups issue kinds into the labels the report shows.
func issueLabel(k firemon.IssueKind) string {
	switch k {
	case firemon.IssueKindDomain, firemon.IssueKindDestinationDomain:
		return "domain"
	case firemon.IssueKindApplication:
		return "application"
	case firemon.IssueKindUser:
		return "user"
	case firemon.IssueKindURLCategory:
		return "url-category"
	case firemon.IssueKindSchedule:
		return "schedule"
	case firemon.IssueKindObject, firemon.IssueKindZone:
		return "unknown-object"
	case firemon.IssueKindUnset, firemon.IssueKindAction, firemon.IssueKindUnsupported, firemon.IssueKindConfig:
		return "other"
	default:
		return "other"
	}
}

// classify names the result: a part certainly permitted with any other
// part (denied or undecided) is partial, since the request is not fully
// served either way; undecided traffic with nothing permitted needs a
// person.
func classify(permitted, blocked, deflt, unknown bool) Status {
	switch {
	case permitted && !blocked && !deflt && !unknown:
		return StatusFullMatch
	case permitted:
		return StatusPartialMatch
	case unknown:
		return StatusIndeterminate
	case blocked:
		return StatusBlocked
	default:
		return StatusNeedNew
	}
}

func pathSummary(p query.Path) Path {
	out := Path{
		From: p.From, To: p.To, Ingress: p.Ingress, Egress: p.Egress, Domain: p.Domain, Application: p.Application,
		Applications: p.AppFamily, AppInferred: p.AppInferred, AppUnidentified: p.AppUnidentified,
		VirtualRouter: p.VirtualRouter, EgressVirtualRouter: p.EgressVirtualRouter,
		PolicyRoute: p.PolicyRoute, Conditions: p.Conditions, NATSkipped: p.NATSkipped, Verdict: p.Verdict,
	}
	for _, d := range p.Decisions {
		if p.Domain != "" && d.Rule != nil {
			patterns := d.Rule.MatchingDomainPatterns(p.Domain, p.Policy.Dst)
			if len(patterns) > 0 && !slices.ContainsFunc(out.DomainMatches, func(m DomainMatch) bool {
				return m.RuleID == d.Rule.ID() && slices.Equal(m.Patterns, patterns)
			}) {
				out.DomainMatches = append(out.DomainMatches, DomainMatch{RuleID: d.Rule.ID(), RuleNumber: d.Rule.RuleNumber(), Patterns: patterns})
			}
		}
		if d.Rule == nil || (d.Outcome != query.OutcomePermit && d.Outcome != query.OutcomeDeny) ||
			len(p.Conditions)+len(d.Possible)+len(d.Assumed) == 0 {
			continue
		}
		h := PathHit{RuleID: d.Rule.ID(), RuleNumber: d.Rule.RuleNumber(), Traffic: describe(d.Space, p)}
		addEarlierRules(&h, d)
		out.ConditionalHits = append(out.ConditionalHits, h)
	}
	for _, a := range p.AppPorts {
		spec := a.Rule.Spec()
		out.AppPorts = append(out.AppPorts, AppPorts{RuleID: spec.ID, RuleNumber: a.Rule.RuleNumber(), Name: spec.Name, Applications: spec.Applications(), Ports: a.Ports.String()})
	}
	if h := p.DestinationNAT; h != nil {
		out.NAT = append(out.NAT, natLine(*h))
	}
	for _, h := range p.SourceNAT {
		out.NAT = append(out.NAT, natLine(h))
	}
	for _, h := range p.Exemptions {
		out.NAT = append(out.NAT, natLine(h))
	}
	for _, ref := range p.NATUncertain {
		n := NAT{RuleID: ref.ID(), Static: ref.Static != nil, Uncertain: true, Traffic: describe(traffic.NewRegion(p.Original), p)}
		if ref.Rule != nil {
			n.VirtualRouter = ref.Rule.Spec().VirtualRouter
		} else if ref.Static != nil {
			n.VirtualRouter = ref.Static.Spec().VirtualRouter
		}
		out.NAT = append(out.NAT, n)
	}
	return out
}

func addEarlierRules(h *PathHit, d query.Decision) {
	earlier := slices.Concat(d.Possible, d.Assumed)
	slices.SortFunc(earlier, func(a, b *firemon.SecurityRule) int { return a.RuleNumber() - b.RuleNumber() })
	for _, rule := range earlier {
		h.Earlier = append(h.Earlier, rule.ID())
		if rule.Action() == firemon.ActionDeny {
			h.EarlierDenies = append(h.EarlierDenies, rule.ID())
		}
		for _, criterion := range rule.Spec().Conditions {
			if criterion.Raw != "" {
				if h.EarlierCriteria == nil {
					h.EarlierCriteria = make(map[string][]string)
				}
				h.EarlierCriteria[rule.ID()] = append(h.EarlierCriteria[rule.ID()], criterion.Raw)
			}
		}
	}
}

func natLine(h query.NATHit) NAT {
	n := NAT{Side: h.Side, Translated: h.Translated.String()}
	if !h.Space.IsEmpty() {
		n.Traffic = compact(h.Space)
	}
	switch {
	case h.Rule != nil:
		spec := h.Rule.Spec()
		if h.Rule.Exempts() {
			n.Exempt, n.Translated = true, ""
		}
		n.RuleID, n.VirtualRouter, n.RuleNumber = spec.ID, spec.VirtualRouter, h.RuleNumber
	case h.Static != nil:
		spec := h.Static.Spec()
		n.RuleID, n.VirtualRouter, n.Static, n.RuleNumber = spec.ID, spec.VirtualRouter, true, h.RuleNumber
	}
	return n
}

// describe writes a decided region; on an unresolved domain path the
// destination is the domain name rather than the address share it stands for.
func describe(r traffic.Region, p query.Path) string {
	return trafficOnPath(r, p).String()
}

func (part pathTraffic) String() string {
	if part.unresolvedDomain == "" {
		return part.region.String()
	}
	parts := make([]string, 0, part.region.Len())
	for _, s := range part.region.Spaces() {
		parts = append(parts, s.Src.String()+" -> "+part.unresolvedDomain+" "+s.Service.String())
	}
	return strings.Join(parts, "; ")
}

// natStatus is the status the NAT part of a plan imposes: a translation
// still to add needs new configuration like an access rule does.
func natStatus(p *design.Plan) Status {
	if p == nil || p.NAT == nil {
		return StatusUnset
	}
	switch p.NAT.Status {
	case design.NATStatusAdded:
		return StatusNeedNew
	case design.NATStatusNeedsAddress, design.NATStatusIndeterminate:
		return StatusIndeterminate
	case design.NATStatusConflict:
		return StatusBlocked
	case design.NATStatusSatisfied, design.NATStatusUnset:
	}
	return StatusUnset
}

// Inside is traffic both of whose ends sit behind one interface of a
// firewall: it does not cross it.
type Inside struct {
	Cluster string `json:"cluster"`
	Zone    string `json:"zone"`
	Traffic string `json:"traffic"`
}

// hullOf writes the smallest ranges holding spaces: per family the lowest
// and highest source and destination, per protocol the destination ports,
// and how many pieces they are.
func hullOf(spaces []traffic.Space) string {
	type span struct{ lo, hi netip.Addr }
	grow := func(m map[bool]*span, a traffic.AddressSet) {
		for _, r := range a.Ranges() {
			v4 := r.From().Is4()
			if sp, ok := m[v4]; !ok {
				m[v4] = &span{r.From(), r.To()}
			} else {
				if r.From().Less(sp.lo) {
					sp.lo = r.From()
				}
				if sp.hi.Less(r.To()) {
					sp.hi = r.To()
				}
			}
		}
	}
	src, dst := map[bool]*span{}, map[bool]*span{}
	var svc traffic.ServiceSet
	for _, s := range spaces {
		grow(src, s.Src)
		grow(dst, s.Dst)
		svc = svc.Union(s.Service)
	}
	text := func(m map[bool]*span) string {
		var parts []string
		for _, v4 := range []bool{true, false} {
			if sp, ok := m[v4]; ok {
				parts = append(parts, sp.lo.String()+"-"+sp.hi.String())
			}
		}
		return strings.Join(parts, ",")
	}
	return "part of " + text(src) + " -> " + text(dst) + " " + serviceHull(svc) + " (" + strconv.Itoa(len(spaces)) + " pieces)"
}
