package access

import (
	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// RuleDecision identifies the rule that decides a traffic scope and its outcome.
// An empty RuleID denotes the firewall default or an unresolved outcome.
type RuleDecision struct {
	RuleID     string        `json:"rule_id,omitempty"`
	RuleNumber int           `json:"rule_number,omitempty"`
	Outcome    query.Outcome `json:"outcome,omitzero"`
}

func ruleDecision(rule *firemon.SecurityRule, outcome query.Outcome) RuleDecision {
	d := RuleDecision{Outcome: outcome}
	if rule != nil {
		d.RuleID, d.RuleNumber = rule.ID(), rule.RuleNumber()
	}
	return d
}

// The v2 report used this label for hits without a native rule.
const defaultRuleLabel = "(default)"

func (d RuleDecision) legacyID() string {
	if d.RuleID == "" {
		return defaultRuleLabel
	}
	return d.RuleID
}

// HasRule reports whether a native rule supplied this hit. The one-based
// position distinguishes a native rule named "(default)" in v2 reports.
func (h Hit) HasRule() bool {
	return h.RuleNumber > 0 || h.RuleID != "" && h.RuleID != defaultRuleLabel
}

type pathTraffic struct {
	region           traffic.Region
	unresolvedDomain string
}

func trafficOnPath(region traffic.Region, path query.Path) pathTraffic {
	part := pathTraffic{region: region}
	if !path.DomainResolved {
		part.unresolvedDomain = path.Domain
	}
	return part
}

type ruleMatch struct {
	hit     Hit
	traffic []pathTraffic
}

// ruleMatches keeps first-seen order across paths. Distinct default outcomes
// (for example, intrazone and interzone) each retain their own traffic.
type ruleMatches struct {
	index   map[RuleDecision]int
	matches []ruleMatch
}

func (m *ruleMatches) record(rule *firemon.SecurityRule, path query.Path, region traffic.Region, fallback query.Outcome) *Hit {
	decision := ruleDecision(rule, fallback)
	i, ok := m.index[decision]
	if !ok {
		if m.index == nil {
			m.index = make(map[RuleDecision]int)
		}
		i = len(m.matches)
		m.index[decision] = i
		hit := Hit{RuleID: decision.legacyID(), RuleNumber: decision.RuleNumber, Final: fallback}
		if rule != nil {
			hit.Name = rule.Spec().Name
		}
		m.matches = append(m.matches, ruleMatch{hit: hit})
	}
	match := &m.matches[i]
	if !region.IsEmpty() {
		match.traffic = append(match.traffic, trafficOnPath(region, path))
	}
	return &match.hit
}

func (m *ruleMatches) hits() []Hit {
	out := make([]Hit, len(m.matches))
	for i, match := range m.matches {
		out[i] = match.hit
		out[i].Traffic = describeAll(match.traffic)
	}
	return out
}
