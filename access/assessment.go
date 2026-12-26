package access

import (
	"slices"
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
	return len(r.Flows) > 0 && !slices.ContainsFunc(r.Flows, func(f Flow) bool { return f.InputIssue != "same_endpoint" })
}

// Assessment is the answer to one request.
type Assessment struct {
	// Targets are the independent services of a mixed request. Request holds their shared selectors.
	Targets      []firemon.ServiceTarget `json:"targets,omitempty"`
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

	// pending keeps the policy coordinates of the withheld slices. A batch
	// must not compare client addresses after an upstream translation.
	pending *pendingTraffic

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
	Inside    []Inside            `json:"inside,omitempty"`
	Firewalls []ClusterAssessment `json:"firewalls"`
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

// ClusterAssessment is the result on one cluster.
type ClusterAssessment struct {
	origin       *scopeOrigin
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
	Basis         []Basis         `json:"basis,omitempty"`
	ZoneConflicts []ZoneConflict  `json:"zone_conflicts,omitempty"`
	Discarded     []query.Discard `json:"discarded,omitempty"`
	Paths         []Path          `json:"paths"`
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
	r := Assessment{TargetKind: "device", Verdict: t.Verdict, Trace: t, CoverageGaps: slices.Clone(t.CoverageGaps), Notes: slices.Clone(notes), Ambiguous: t.Ambiguous, SharedProtection: t.SharedProtection, ZonesNeeded: t.ZonesNeeded, ZoneGaps: t.ZoneGaps, UnlocatedDomains: t.UnlocatedDomains, Firewalls: []ClusterAssessment{}}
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
func decidingRules(f ClusterAssessment) []string {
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
func firewallReport(c inventory.Crossing) ClusterAssessment {
	f := ClusterAssessment{
		Cluster: c.Cluster, ClusterID: c.ClusterID, EvaluatedMember: c.EvaluatedMember(), Members: c.Members, Devices: c.Devices, Ownership: c.Ownership,
		Discarded: c.Discarded, ForwardingIssue: c.ForwardingIssue, Incomplete: c.Incomplete, ZonesNeeded: len(c.ZoneGaps) > 0,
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
