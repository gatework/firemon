package inventory

import (
	"context"
	"errors"
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// NATQuery locates an address on either side of a translation. The optional
// endpoints and service narrow the original packets, before translation.
type NATQuery struct {
	Address       traffic.AddressSet
	Source        traffic.AddressSet
	Destination   traffic.AddressSet
	Service       traffic.ServiceSet
	VirtualRouter string
	ClusterID     string
	IncludeRules  bool
}

// NATResult separates verified first matches from unresolved address uses.
// RuleEvidence includes disabled or shadowed rules only when requested.
type NATResult struct {
	CoverageGaps   []CoverageGap     `json:"coverage_gaps,omitempty"`
	CheckedMembers int               `json:"checked_members"`
	Mappings       []MemberNATResult `json:"mappings"`
	Candidates     []MemberNATResult `json:"candidates,omitempty"`
	RuleEvidence   []MemberNATResult `json:"rule_evidence,omitempty"`
}

// MemberNATResult binds each entry to the member that supplied its configuration.
// ClusterID is empty for a standalone device.
type MemberNATResult struct {
	ClusterID       string         `json:"cluster_id,omitempty"`
	EvaluatedMember Device         `json:"evaluated_member"`
	Entries         []query.NATUse `json:"entries"`
	VirtualRouters  []string       `json:"virtual_routers_checked"`
}

// LookupNAT finds inbound publications and outbound translations. Only packets
// placed on the member and decided by the native first match enter Mappings.
func (inv *Inventory) LookupNAT(ctx context.Context, request NATQuery) (NATResult, error) {
	if err := ctx.Err(); err != nil {
		return NATResult{}, err
	}
	if request.Address.IsEmpty() {
		return NATResult{}, errors.New("inventory: NAT lookup requires an address")
	}
	scope := query.Request{Src: request.Source, Dst: request.Destination, Service: request.Service, VirtualRouter: request.VirtualRouter, At: inv.now()}
	placement, err := inv.placeNAT(ctx, request.Address, scope)
	if errors.Is(err, errEvaluationLimit) {
		return NATResult{Mappings: []MemberNATResult{}, CoverageGaps: []CoverageGap{{Reason: EvaluationLimit, Detail: err.Error()}}}, nil
	}
	if err != nil {
		return NATResult{}, err
	}
	result := NATResult{Mappings: []MemberNATResult{}, CoverageGaps: inv.CoverageGaps()}
	for _, cluster := range inv.Clusters() {
		if err := ctx.Err(); err != nil {
			return NATResult{}, err
		}
		if request.ClusterID != "" && request.ClusterID != cluster {
			continue
		}
		m := inv.primary(cluster)
		if gaps := m.fw.EvaluationGaps(); len(gaps) > 0 {
			result.CoverageGaps = append(result.CoverageGaps, CoverageGap{ClusterID: cluster, Member: m.name,
				Reason: IncompleteConfiguration, VirtualSystem: m.fw.VirtualSystem(), Detail: gaps[0].Reason, Evidence: m.evidence})
			continue
		}
		routers := query.NATLookupRouters(m.fw)
		if scope.VirtualRouter != "" {
			if !slices.Contains(routers, scope.VirtualRouter) {
				continue
			}
			routers = []string{scope.VirtualRouter}
		}
		result.CheckedMembers++
		member := MemberNATResult{ClusterID: m.clusterID, EvaluatedMember: inv.Devices(cluster)[0], VirtualRouters: routers}
		if err := inv.collectMemberNAT(ctx, &result, member, m, request, scope, placement); err != nil {
			return NATResult{}, err
		}
	}
	return result, ctx.Err()
}

func (inv *Inventory) collectMemberNAT(ctx context.Context, result *NATResult, member MemberNATResult, m *member, request NATQuery, scope query.Request, placement natPlacement) error {
	matched, pending := member, member
	for _, vr := range member.VirtualRouters {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := inv.lookupNAT(ctx, m, m.context(vr), request.Address, scope, placement)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			entry.ObjectLines = m.fw.NATObjectSource(entry.Rule, entry.Static)
			for _, match := range entry.FirstMatches {
				matched.Entries = append(matched.Entries, entry.ForMatch(match))
			}
			if entry.State == query.NATStatePossible {
				pending.addCandidate(entry)
			}
			if request.IncludeRules {
				member.Entries = append(member.Entries, entry)
			}
		}
	}
	if len(matched.Entries) > 0 {
		result.Mappings = append(result.Mappings, matched)
	}
	if len(pending.Entries) > 0 {
		result.Candidates = append(result.Candidates, pending)
	}
	if len(member.Entries) > 0 {
		result.RuleEvidence = append(result.RuleEvidence, member)
	}
	return nil
}

// Confirmed parts of a candidate rule already have their own mapping records.
func (m *MemberNATResult) addCandidate(entry query.NATUse) {
	remaining := traffic.NewRegion(entry.Query)
	for _, match := range entry.FirstMatches {
		remaining = remaining.Subtract(match.Before)
	}
	entry.ConfirmedMatch, entry.FirstMatches = false, nil
	for _, part := range remaining.Spaces() {
		entry.Query = part
		entry.QueryServiceAfter = part.Service
		if entry.Rule != nil {
			if port := entry.Rule.Spec().TranslatedDestination.Port; port != 0 {
				entry.QueryServiceAfter = part.Service.WithDestinationPort(port)
			}
		}
		m.Entries = append(m.Entries, entry)
	}
}
