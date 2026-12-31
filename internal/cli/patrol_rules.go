package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/health"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
)

// Compare only within the same cluster, primary and virtual system. Rule
// positions join one analysis to its own rulebase, never two snapshots.
type policyReview struct {
	health.Counts
	scope     string
	ambiguous bool
	rules     map[string]*firemon.SecurityRule
	issues    map[string]map[string]evidence.Digest
}

func reviewPolicies(ctx context.Context, s *configuration.SnapshotSet, name string, at time.Time) (policyReview, error) {
	var p policyReview
	if s == nil {
		return p, nil
	}
	fw := s.Inventory.Firewall(name)
	if fw == nil || len(fw.EvaluationGaps()) > 0 {
		return p, nil
	}
	review, err := converge.AnalyzeContext(ctx, fw, converge.Options{Now: func() time.Time { return at }})
	if err != nil {
		return p, err
	}
	cfg := fw.Config()
	p.scope = strings.Join([]string{name, s.Inventory.Primary(name), cfg.VirtualSystem}, "\x00")
	p.Counts = health.CountsOf(fw, review)
	p.rules = make(map[string]*firemon.SecurityRule)
	p.issues = make(map[string]map[string]evidence.Digest)
	rules := fw.Rules()
	for _, r := range rules {
		if r.ID() == "" || p.rules[r.ID()] != nil {
			p.ambiguous = true
		}
		p.rules[r.ID()] = r
	}
	for _, f := range review.Findings {
		var group string
		switch f.Category { //nolint:exhaustive // Only categories counted in patrol.
		case converge.CategoryNoLog:
			group = "unlogged"
		case converge.CategoryBroad:
			group = "broad"
		case converge.CategoryRedundant, converge.CategoryShadowed, converge.CategoryDisabled, converge.CategoryExpired, converge.CategoryIncomplete, converge.CategoryNeverMatches:
			group = "ineffective"
		default:
			continue
		}
		if f.RuleNumber <= 0 || f.RuleNumber > len(rules) {
			p.ambiguous = true
			continue
		}
		r := rules[f.RuleNumber-1]
		spec := r.Spec()
		// A description change alone does not change effective policy.
		spec.Description, spec.Name = "", ""
		raw, err := json.Marshal([]any{spec, r.Match(), r.Bound()})
		if err != nil {
			return p, fmt.Errorf("firemon: fingerprint rule: %w", err)
		}
		if p.issues[group] == nil {
			p.issues[group] = make(map[string]evidence.Digest)
		}
		p.issues[group][r.ID()] = evidence.DigestOf(raw)
	}
	return p, nil
}

// If no rule changed, retain the compact category summary. For a replacement
// show both transitions even when they cancel out in the total.
func policyDeltas(out *patrol.Report, item patrol.Item, before, after policyReview, category, label string, assistant bool) bool {
	a, b := before.issues[category], after.issues[category]
	if len(a)+len(b) == 0 {
		return false
	}
	if before.ambiguous || after.ambiguous || before.scope != after.scope {
		item.Status, item.Summary = "unknown", "规则身份不唯一或策略作用域变化，需复核"
		item.Gaps = []string{"policy_scope_ambiguous"}
		out.Gaps = append(out.Gaps, item.Gaps...)
		appendPatrolItem(out, item, -1, -1)
		return true
	}
	ids := slices.AppendSeq(slices.Collect(maps.Keys(a)), maps.Keys(b))
	slices.Sort(ids)
	changed := false
	for n, id := range slices.Compact(ids) {
		if a[id] == b[id] {
			continue
		}
		row := item
		row.Identity += "\x00" + id
		shown := term.SingleLine(id)
		if assistant {
			shown = fmt.Sprintf("Rule-%d", n+1)
		}
		row.Subject += " / " + shown
		row.Impact, row.Unit = 1, "条策略"
		switch {
		case b[id] == "":
			row.Impact = 0
			row.Status, row.Summary = "pass", fmt.Sprintf("后次配置已无该项%s，当前共 %d 项", label, len(b))
			appendPatrolItem(out, row, 1, 0)
		case a[id] == "":
			row.Status, row.Summary = "difference", fmt.Sprintf("新增%s，当前共 %d 项", label, len(b))
			appendPatrolItem(out, row, 0, 1)
		default:
			row.Status, row.Summary = "difference", "规则匹配条件或动作已改变，仍存在"+label
			row.Gaps = []string{"rule_semantics_changed"}
			out.Gaps = append(out.Gaps, row.Gaps...)
			appendPatrolItem(out, row, -1, 1)
		}
		changed = true
	}
	if changed {
		remaining := 0
		for id, d := range b {
			if a[id] == d {
				remaining++
			}
		}
		if remaining > 0 {
			item.Status, item.Summary = "difference", fmt.Sprintf("另有 %d 项%s持续存在", remaining, label)
			appendPatrolItem(out, item, remaining, remaining)
		}
	}
	return changed
}
