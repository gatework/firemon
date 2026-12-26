package access

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Analyzer evaluates requests and verifies changes against an inventory of configurations.
type Analyzer struct {
	inventory *inventory.Inventory
	options   Options
}

// Options supplies evidence and presentation information for one analysis.
// The packet and policy selectors always come from the request or intent.
type Options struct {
	// Input retains the ticket's original address items, order and parsing notes.
	Input intake.Request
	// FlowPage selects detailed client pairs. The assessment always covers the whole ticket.
	FlowPage int
	// Resolved supplies observed DNS answers for plans or requests without their own answers.
	Resolved map[string][]netip.Addr
	// RequireResolvedDomains preserves failed DNS lookups as pending scopes
	// for both current-policy queries and plans.
	RequireResolvedDomains bool
	// MissingConfigurations lists members expected in the evidence set but unavailable.
	MissingConfigurations []string
}

// NewAnalyzer binds access analysis to the immutable inventory supplied by the caller.
func NewAnalyzer(inv *inventory.Inventory) *Analyzer { return &Analyzer{inventory: inv} }

// WithOptions returns a copy of the analyzer configured for this request.
func (a *Analyzer) WithOptions(options Options) *Analyzer {
	options.Input.Targets = slices.Clone(options.Input.Targets)
	options.Input.DstDomains = slices.Clone(options.Input.DstDomains)
	options.Input.Applications = slices.Clone(options.Input.Applications)
	options.Input.SrcItems = slices.Clone(options.Input.SrcItems)
	options.Input.DstItems = slices.Clone(options.Input.DstItems)
	options.Input.Notes = slices.Clone(options.Input.Notes)
	options.Resolved = cloneAnswers(options.Resolved)
	options.MissingConfigurations = slices.Clone(options.MissingConfigurations)
	return &Analyzer{inventory: a.inventory, options: options}
}

func cloneAnswers(answers map[string][]netip.Addr) map[string][]netip.Addr {
	out := maps.Clone(answers)
	for name, ips := range out {
		out[name] = slices.Clone(ips)
	}
	return out
}

// BridgePolicyCheck records policy evidence for a possible transparent-zone pair.
type BridgePolicyCheck struct {
	Device string             `json:"device"`
	From   string             `json:"from_zone,omitempty"`
	To     string             `json:"to_zone,omitempty"`
	Scope  Scope              `json:"request"`
	Policy *ClusterAssessment `json:"policy,omitempty"`
}

// Proposal is the current assessment together with the member proofs selected for delivery.
type Proposal struct {
	Assessment

	// Intent is the submitted change, including its validity and NAT requirements.
	Intent design.Intent `json:"intent"`
	// Plans includes independently verified changes and confirmed unchanged hops.
	// The corresponding member evidence is serialized under firewalls.
	Plans []inventory.ClusterPlan `json:"-"`
	// OwnershipCandidates are locally verified but their placement is unresolved.
	// They cannot be used as delivery or batch proofs.
	OwnershipCandidates []inventory.ClusterPlan `json:"-"`
}

// Evaluate assesses the current first-match policy and every known forwarding hop.
func (a *Analyzer) Evaluate(ctx context.Context, request query.Request) (Assessment, error) {
	proposal, err := a.analyze(ctx, request, nil)
	return proposal.Assessment, err
}

// Plan verifies the intent across all known hops. A review-required ticket can
// still carry independent, verified member changes for its proven traffic.
func (a *Analyzer) Plan(ctx context.Context, intent design.Intent) (Proposal, error) {
	return a.analyze(ctx, intent.Request(time.Time{}), &intent)
}

func (a *Analyzer) at(ctx context.Context, at time.Time) (*Analyzer, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if a == nil || a.inventory == nil {
		return nil, time.Time{}, errors.New("access: inventory is required")
	}
	inv, at, err := a.inventory.At(at)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &Analyzer{inventory: inv, options: a.options}, at, nil
}

func (a *Analyzer) analyze(ctx context.Context, request query.Request, intent *design.Intent) (Proposal, error) {
	fixed, at, err := a.at(ctx, request.At)
	if err != nil {
		return Proposal{}, err
	}
	request.At = at
	return fixed.analyzeAt(ctx, request, intent, nil)
}

func (a *Analyzer) analyzeAt(ctx context.Context, request query.Request, intent *design.Intent, union *[]requestPart) (Proposal, error) {
	if request.Src.IsEmpty() || request.Service.IsEmpty() || request.Dst.IsEmpty() && len(request.DstDomains) == 0 {
		return Proposal{}, query.ErrEmptyRequest
	}
	if request.Resolved == nil {
		request.Resolved = cloneAnswers(a.options.Resolved)
	}
	request.RequireResolvedDomains = request.RequireResolvedDomains || a.options.RequireResolvedDomains
	ctx = query.WithWorkBudget(ctx, 0)
	gaps := a.inventory.CoverageGaps()
	designing := intent != nil && len(gaps) == 0 && len(a.options.MissingConfigurations) == 0
	var desired design.Intent
	if intent != nil {
		desired = *intent
	}
	trace, located, proposed, err := a.locate(ctx, request, desired, designing)
	if err != nil {
		return Proposal{}, err
	}

	input := a.options.Input
	input.SrcItems = addressItems(located.Src, input.SrcItems)
	input.DstItems = addressItems(located.Dst, input.DstItems)
	coverage, err := assessCoverage(ctx, a.inventory, located, trace, input, desired, proposed, designing)
	if err != nil {
		return Proposal{}, err
	}
	if query.WorkExhausted(ctx) {
		coverage = limitedCoverage(located, trace)
	}
	firewalls := make(map[string]*firemon.Firewall)
	for _, name := range a.inventory.Clusters() {
		firewalls[name] = a.inventory.Firewall(name)
	}
	result := Build(input.Notes, trace, firewalls, withPlanDiagnostics(coverage.plans, proposed))
	result = result.WithFlowMatrix(trace, firewalls, input.SrcItems, input.DstItems, located.Service, a.options.FlowPage)
	keepRequestedApplications(result.Flows, request.Applications)
	keepRequestedApplications(result.FlowMatrix.Items, request.Applications)
	result.Request, result.EvaluatedAt = request, located.At
	result.Verdict = result.packetVerdict()
	setDisposition(&result, designing)
	coverage.apply(&result)
	result.BridgeChecks, err = a.bridgeChecks(ctx, located, trace, firewalls)
	if err != nil {
		return Proposal{}, err
	}
	recordMissingConfigs(&result, gaps, a.options.MissingConfigurations)
	result.Resolutions, err = resolutions(ctx, result, located, coverage, desired.NAT != nil)
	if err != nil {
		return Proposal{}, err
	}
	if union != nil && designing && !result.NoFirewallTraversal() {
		if len(coverage.parts) > 0 {
			*union = append(*union, coverage.parts...)
		} else if !result.NeedsReview {
			*union = append(*union, requestPart{request: request, space: request.Space(), trace: trace, plans: coverage.plans})
		}
	}
	return Proposal{Assessment: result, Intent: desired, Plans: coverage.plans, OwnershipCandidates: ownershipCandidates(result, trace, proposed)}, ctx.Err()
}

func recordMissingConfigs(result *Assessment, gaps []inventory.CoverageGap, missing []string) {
	if len(gaps) > 0 || len(missing) > 0 {
		result.MissingConfigurations = slices.Clone(missing)
		for _, gap := range gaps {
			if gap.Member != "" && !slices.Contains(result.MissingConfigurations, gap.Member) {
				result.MissingConfigurations = append(result.MissingConfigurations, gap.Member)
			}
		}
		result.Verdict, result.Disposition, result.NeedsReview = query.VerdictIndeterminate, ReviewRequired, true
		result.ReviewReason = ReviewIssue{Code: MissingConfigurations, Detail: strings.Join(result.MissingConfigurations, ", ")}
		if len(result.MissingConfigurations) == 0 {
			result.ReviewReason = ReviewIssue{Code: IncompleteEvidence, Detail: gaps[0].Reason, ClusterID: gaps[0].ClusterID}
		}
	}
}

func (a *Analyzer) locate(ctx context.Context, request query.Request, intent design.Intent, designing bool) (inventory.Trace, query.Request, []inventory.ClusterPlan, error) {
	if _, host := request.Src.Single(); host && request.Src.Equal(request.Dst) && len(request.DstDomains) == 0 && intent.NAT == nil {
		return inventory.Trace{}, request, nil, nil
	}
	if designing && intent.NAT != nil {
		plans, err := a.inventory.PlanContext(ctx, intent)
		if err != nil {
			return inventory.Trace{}, request, nil, err
		}
		trace, publicRequest, err := locatePublished(ctx, a.inventory, request, *intent.NAT, plans)
		return trace, publicRequest, plans, err
	}
	trace, err := a.inventory.LocateContext(ctx, request)
	if err != nil || !designing {
		return trace, request, nil, err
	}
	plans, err := a.inventory.PlanTraceContext(ctx, trace, intent)
	return trace, request, plans, err
}

func addressItems(addresses traffic.AddressSet, items []traffic.AddressSet) []traffic.AddressSet {
	if addresses.IsEmpty() {
		return nil
	}
	if len(items) > 0 && traffic.UnionAll(items...).Equal(addresses) {
		return items
	}
	prefixes := addresses.Prefixes()
	out := make([]traffic.AddressSet, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, traffic.NewAddressSet(prefix))
	}
	return out
}

func (a *Analyzer) bridgeChecks(ctx context.Context, request query.Request, trace inventory.Trace, firewalls map[string]*firemon.Firewall) ([]BridgePolicyCheck, error) {
	var out []BridgePolicyCheck
	for _, gap := range trace.ZoneGaps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		checks, err := a.inventory.BridgePolicyChecksContext(ctx, gap, request)
		if err != nil {
			return nil, err
		}
		scope := Scope{Src: gap.Traffic.Src.String(), Dst: cmp.Or(gap.Domain, gap.Traffic.Dst.String()), Service: gap.Traffic.Service.String(), Applications: gap.Applications}
		if len(checks) == 0 && !slices.ContainsFunc(trace.Crossings, func(c inventory.Crossing) bool { return c.Cluster == gap.Cluster }) {
			name := gap.Cluster
			if members := a.inventory.Devices(gap.Cluster); len(members) > 0 {
				name = members[0].Label()
			}
			out = append(out, BridgePolicyCheck{Device: name, Scope: scope})
		}
		for _, crossing := range checks {
			fw := Build(nil, inventory.Trace{Crossings: []inventory.Crossing{crossing}}, firewalls, nil).Firewalls[0]
			part := crossing.Parts[0]
			out = append(out, BridgePolicyCheck{Device: Device(fw).Label(), From: part.FromZone, To: part.ToZone, Scope: scope, Policy: &fw})
		}
	}
	return out, nil
}

func ownershipCandidates(result Assessment, trace inventory.Trace, proposed []inventory.ClusterPlan) []inventory.ClusterPlan {
	if len(proposed) == 0 || len(trace.Ambiguous) == 0 || len(result.PendingScopes) == 0 ||
		slices.ContainsFunc(result.PendingScopes, func(scope Scope) bool { return scope.Code != AmbiguousOwnership }) {
		return nil
	}
	trace.Ambiguous = nil
	if scopeIssue(trace, proposed, true).Code != "" {
		return nil
	}
	var candidates []inventory.ClusterPlan
	for _, plan := range proposed {
		if plan.Plan.Ready() && VerifiedMemberPlan(plan.Plan) && plan.Plan.NAT == nil && slices.ContainsFunc(result.Firewalls, func(fw ClusterAssessment) bool {
			return fw.Cluster == plan.Cluster && !fw.Plan.Ready()
		}) {
			candidates = append(candidates, plan)
		}
	}
	return candidates
}
