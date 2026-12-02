package report

import (
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// ObservedPath adds the evaluated packet and each deciding policy to the
// routing and NAT evidence of one observed access path.
type ObservedPath struct {
	Path
	Arrival   traffic.Space  `json:"arrival"`
	Policy    *traffic.Space `json:"policy_packet,omitempty"`
	AfterDNAT *traffic.Space `json:"after_dnat,omitempty"`
	Decisions []HopDecision  `json:"decisions,omitempty"`
}

// ObservedAccess preserves the policy and NAT evidence of the actual query,
// including uncertain alternatives and any premises affecting its decisions.
func ObservedAccess(cluster string, res *query.Result) ([]ObservedPath, []Premise) {
	paths := make([]ObservedPath, 0, len(res.Paths))
	for _, p := range res.Paths {
		path := ObservedPath{Path: pathSummary(p), Arrival: p.Original}
		if len(p.NATUncertain) == 0 {
			path.Policy = &p.Policy
			if p.DestinationNAT != nil {
				path.AfterDNAT = &p.Translated
			}
		}
		for _, d := range p.Decisions {
			decision := HopDecision{Outcome: d.Outcome}
			if d.Rule != nil {
				decision.Rule, decision.Name, decision.Position = d.Rule.ID(), d.Rule.Spec().Name, d.Rule.Position()+1
			}
			decision.Traffic = describe(d.Space, p)
			for _, r := range d.Possible {
				decision.Possible = append(decision.Possible, r.ID())
			}
			path.Decisions = append(path.Decisions, decision)
		}
		paths = append(paths, path)
	}
	premises := premisesOf(inventory.Crossing{Cluster: cluster, Paths: res.Paths})
	if res.ZonesNeeded && !res.Unplaced && !res.Request.Strict {
		premises = append(premises, Premise{Kinds: []string{PremiseBridge}, Cluster: cluster})
	}
	return paths, premises
}
