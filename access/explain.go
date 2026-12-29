package access

import (
	"context"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// DecisionDetail ties one already evaluated policy region to its first
// definite match. Possible earlier matches can make Outcome unknown even
// when FirstMatch has a definite fallback. Neither is an end-to-end verdict.
type DecisionDetail struct {
	Cluster     string `json:"cluster"`
	Member      string `json:"member"`
	Path        int    `json:"path"`
	From        string `json:"from,omitempty"`
	To          string `json:"to,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Application string `json:"application,omitempty"`
	// Traffic is in policy coordinates, not the client addresses before NAT.
	Traffic      string         `json:"traffic"`
	FirstMatch   RuleDecision   `json:"first_match"`
	Outcome      query.Outcome  `json:"outcome"`
	Premises     []Premise      `json:"premises,omitempty"`
	Possible     []PossibleRule `json:"possible,omitempty"`
	PathConflict bool           `json:"path_conflict,omitempty"`
	Incomplete   bool           `json:"incomplete,omitempty"`
}

// PossibleRule identifies an earlier, undecidable match in policy order.
type PossibleRule struct {
	RuleID     string         `json:"rule_id"`
	RuleNumber int            `json:"rule_number"`
	Action     firemon.Action `json:"action"`
}

// Explain projects a single trace in evaluation order. It never reconstructs
// matches from display labels or reevaluates rules against changed inputs.
// Return a prefix of complete decisions, never a row missing its conditions.
func Explain(ctx context.Context, t inventory.Trace, fws map[string]*firemon.Firewall) (rows []DecisionDetail, truncated bool, err error) {
	const maxRows = 64
	remaining := 256
	for _, c := range t.Crossings {
		for i := range c.Paths {
			p := &c.Paths[i]
			for _, d := range p.Decisions {
				if err := ctx.Err(); err != nil {
					return nil, false, err
				}
				if len(rows) == maxRows || len(d.Possible) > remaining {
					return rows, true, nil
				}
				row := decisionDetail(c, i, p, d, fws[c.Cluster])
				remaining -= len(row.Premises) + len(row.Possible)
				if remaining < 0 {
					return rows, true, nil
				}
				rows = append(rows, row)
			}
		}
	}
	return rows, false, ctx.Err()
}

func decisionDetail(c inventory.Crossing, i int, p *query.Path, d query.Decision, fw *firemon.Firewall) DecisionDetail {
	spaces := d.Space.Spaces()
	row := DecisionDetail{Cluster: c.Cluster, Member: c.Firewall, Path: i + 1, From: p.From, To: p.To, Domain: p.Domain, Application: p.Application,
		Traffic: boundedText(spaces), FirstMatch: ruleDecision(d.Rule, d.FallbackOutcome), Outcome: d.Outcome,
		PathConflict: d.PathConflict, Incomplete: c.CoverageGap != nil || c.Incomplete || p.Incomplete}
	for _, r := range d.Possible {
		row.Possible = append(row.Possible, PossibleRule{RuleID: r.ID(), RuleNumber: r.RuleNumber(), Action: r.Spec().Action})
	}
	for _, r := range d.Conditional() {
		pr := rulePremise(c.Cluster, p, r)
		pr.Member = c.Firewall
		row.Premises = append(row.Premises, pr)
	}
	if p.AppInferred && p.AppDecisive {
		for _, g := range p.ApplicationGuesses() {
			if !slices.ContainsFunc(spaces, func(s traffic.Space) bool { return !p.OriginalPart(s).Service.Intersect(g.Service).IsEmpty() }) {
				continue
			}
			if fw != nil {
				for j, app := range g.Apps {
					g.Apps[j] = fw.ApplicationDisplay(app)
				}
			}
			row.Premises = append(row.Premises, Premise{Cluster: c.Cluster, Member: c.Firewall, Kinds: []string{PremiseApplication}, Service: g.Service.String(), Applications: g.Apps, AppUnidentified: g.Unidentified()})
		}
	}
	return row
}
