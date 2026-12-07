package migrate

import "github.com/gatework/firemon"

// ReviewCode identifies what must be resolved before cutover.
type ReviewCode string

// Reasons a migration draft requires operator review.
const (
	ReviewHA             ReviewCode = "ha"
	ReviewDefaultAction  ReviewCode = "default_action"
	ReviewSecurityRule   ReviewCode = "security_rule"
	ReviewInspection     ReviewCode = "inspection"
	ReviewNAT            ReviewCode = "nat"
	ReviewForwarding     ReviewCode = "forwarding"
	ReviewExternalPolicy ReviewCode = "external_policy"
	ReviewSourceEvidence ReviewCode = "source_evidence"
	ReviewReadback       ReviewCode = "target_readback"
)

// ReviewIssue links a cutover requirement to an entry in the fidelity report.
type ReviewIssue struct {
	Code   ReviewCode `json:"code"`
	Kind   ItemKind   `json:"kind,omitempty"`
	Source string     `json:"source,omitempty"`
	Reason string     `json:"reason"`
}

func (tr *translator) requireReview(code ReviewCode, kind ItemKind, source, reason string) {
	tr.review = append(tr.review, ReviewIssue{Code: code, Kind: kind, Source: source, Reason: reason})
}

// reviewTranslation inspects the final fidelity after command readback. A
// purely descriptive difference or a difference to a disabled rule can
// remain in Items without making the draft unsafe to cut over.
func (tr *translator) reviewTranslation(res *Result) {
	bound := make(map[string]bool, len(tr.src.PolicyBindings))
	for _, b := range tr.src.PolicyBindings {
		bound[b.Policy] = true
	}
	var rule, pbr int
	for _, item := range res.Items {
		switch item.Kind {
		case ItemKindRule:
			tr.reviewRule(item, tr.src.Rules[rule])
			rule++
		case ItemKindPolicyRoute:
			entry := tr.src.PolicyRoutes[pbr]
			pbr++
			if !entry.Disabled && bound[entry.Policy] && item.Fidelity != FidelityExact {
				tr.requireReview(ReviewForwarding, item.Kind, item.Source, item.Reason)
			}
		case ItemKindDefault:
			if item.Fidelity != FidelityExact {
				tr.requireReview(ReviewDefaultAction, item.Kind, item.Source, item.Reason)
			}
		case ItemKindVirtualRouter, ItemKindZone, ItemKindRoute, ItemKindPolicyBinding:
			if item.Fidelity != FidelityExact {
				tr.requireReview(ReviewForwarding, item.Kind, item.Source, item.Reason)
			}
		case ItemKindUnset, ItemKindInterface, ItemKindSchedule, ItemKindAddress, ItemKindAddressGroup,
			ItemKindService, ItemKindServiceGroup, ItemKindNAT, ItemKindExternal:
			// References to affected objects and schedules are checked on
			// their rules. NAT and external risks are recorded at translation.
		}
	}
	if res.ReadbackIssue != "" {
		tr.requireReview(ReviewReadback, ItemKindUnset, "", res.ReadbackIssue)
	}
	res.ReviewIssues = tr.review
}

func (tr *translator) reviewRule(item Item, rule firemon.SecurityRuleSpec) {
	if rule.Disabled || rule.Incomplete != "" || item.Fidelity == FidelityExact {
		return
	}
	code := ReviewSecurityRule
	if len(rule.Inspection) > 0 && item.Fidelity == FidelityApproximate {
		code = ReviewInspection
	}
	tr.requireReview(code, item.Kind, item.Source, item.Reason)
}
