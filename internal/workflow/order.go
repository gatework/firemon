package workflow

import (
	"context"
	"fmt"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/query"
)

// ObservationIssue identifies the evidence needed before a policy verdict can
// settle an order. A policy decision can still be a denial.
type ObservationIssue string

// PolicyDecision is the only complete observation. Other values identify missing evidence.
const (
	NoObservation  ObservationIssue = "no_observation"
	NATPending     ObservationIssue = "nat_pending"
	NoPath         ObservationIssue = "no_path"
	UnknownZones   ObservationIssue = "unknown_zones"
	Incomplete     ObservationIssue = "partial_coverage"
	Unplaced       ObservationIssue = "unplaced"
	Unrouted       ObservationIssue = "unrouted"
	PolicyDecision ObservationIssue = "policy_decision"
)

// Observation records a single reviewed intent on one member. NATVerified is
// absent when the intent did not request NAT.
type Observation struct {
	Issue        ObservationIssue
	Detail       string
	UnknownZones []string
	Verdict      query.Verdict
	Verified     bool
	NATVerified  *bool
	Paths        []access.ObservedPath
	Premises     []access.Premise
}

// VerifyAccess checks the observed, compiled configuration at the review time.
// Receipt, source identity and persistence are separate order requirements.
func VerifyAccess(ctx context.Context, s filestore.Snapshot, vendor firemon.Vendor, cluster string, in design.Intent, at time.Time) (Observation, error) {
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	if s.Firewall == nil {
		return Observation{Issue: NoObservation}, nil
	}
	p, err := bootstrap.Lookup(vendor, s.Firewall.Location(), s.ServiceBook)
	if err != nil {
		return Observation{}, fmt.Errorf("lookup platform: %w", err)
	}
	planner := design.New(s.Firewall, design.Options{Capabilities: p.Capabilities, Now: func() time.Time { return at }})
	policy, natIssue, err := planner.ObserveAccess(ctx, in)
	if err != nil {
		return Observation{}, err
	}
	return observedPolicy(cluster, in, policy, natIssue), nil
}

func observedPolicy(cluster string, in design.Intent, policy *query.Result, natIssue string) Observation {
	var c Observation
	if in.NAT != nil && in.NAT.Mode != design.NATModeUnset {
		proven := natIssue == "" && policy != nil
		c.NATVerified = &proven
	}
	if policy != nil {
		c.Paths, c.Premises = access.ObservedAccess(cluster, policy)
		c.Verdict = policy.Verdict
	}
	switch {
	case natIssue != "":
		c.Issue, c.Detail = NATPending, natIssue
	case policy == nil:
		c.Issue = NoPath
	case len(policy.UnknownZones) > 0:
		c.Issue, c.UnknownZones = UnknownZones, policy.UnknownZones
	case policy.Incomplete:
		c.Issue = Incomplete
	case policy.ZonesNeeded && (policy.Unplaced || in.Strict):
		c.Issue = Unplaced
	case !policy.Unrouted.IsEmpty():
		c.Issue, c.Detail = Unrouted, policy.Unrouted.String()
	default:
		c.Issue = PolicyDecision
		c.Verified = policy.Verdict == query.VerdictAllowed
	}
	return c
}
