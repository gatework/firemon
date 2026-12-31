package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
)

type flowWatch struct {
	Name     string `yaml:"name"`
	Src      string `yaml:"src"`
	Dst      string `yaml:"dst"`
	Service  string `yaml:"service"`
	VR       string `yaml:"vr"`
	FromZone string `yaml:"from_zone"`
	ToZone   string `yaml:"to_zone"`
	At       string `yaml:"at"`
	Expected string `yaml:"expected"`
	Severity string `yaml:"severity"`
}

func (w flowWatch) request(at time.Time) (query.Request, error) {
	src, se := netip.ParseAddr(w.Src)
	dst, de := netip.ParseAddr(w.Dst)
	proto, port, _ := strings.Cut(w.Service, "/")
	p, pe := strconv.ParseUint(port, 10, 16)
	service, ve := traffic.ParseServiceSet(w.Service)
	_, ee := assess.ParseSeverity(cmp.Or(w.Severity, "high"))
	if se != nil || de != nil || !src.Is4() || !dst.Is4() || src == dst || (proto != "tcp" && proto != "udp") || pe != nil || p == 0 || strconv.FormatUint(p, 10) != port || ve != nil || ee != nil || (w.Expected != "allow" && w.Expected != "deny") || strings.TrimSpace(w.Name) == "" || len(w.Name) > 128 || term.SingleLine(w.Name) != w.Name {
		return query.Request{}, bootstrap.FieldError("firemon.patrol.targets")
	}
	for _, value := range []string{w.VR, w.FromZone, w.ToZone} {
		if len(value) > 128 || term.SingleLine(value) != value || strings.TrimSpace(value) != value {
			return query.Request{}, bootstrap.FieldError("firemon.patrol.targets")
		}
	}
	if w.At != "" {
		instant, err := time.Parse(time.RFC3339, w.At)
		if err != nil || instant.IsZero() {
			return query.Request{}, bootstrap.FieldError("firemon.patrol.at")
		}
		at = instant
	}
	return query.Request{VirtualRouter: w.VR, FromZone: w.FromZone, ToZone: w.ToZone, Src: traffic.NewAddressSet(netip.PrefixFrom(src, 32)), Dst: traffic.NewAddressSet(netip.PrefixFrom(dst, 32)), Service: service, Strict: true, At: at}, nil
}

func (w flowWatch) key() string {
	return strings.Join([]string{w.Src, w.Dst, w.Service, w.VR, w.FromZone, w.ToZone, w.At}, "\x00")
}

func (w flowWatch) check(ctx context.Context, s *configuration.SnapshotSet, at time.Time) (string, string, error) {
	if s == nil {
		return "unknown", "flow_evidence_incomplete", nil
	}
	req, err := w.request(at)
	if err != nil {
		return "", "", err
	}
	result, err := access.NewAnalyzer(s.Inventory).Evaluate(ctx, req)
	if err != nil {
		return "", "", err
	}
	if result.Status == access.StatusNeedNew && !result.NeedsReview && len(result.CoverageGaps) == 0 && len(result.MissingConfigurations) == 0 && len(result.Firewalls) > 0 {
		return "unknown", "no_matching_rule", nil
	}
	if result.NeedsReview || len(result.CoverageGaps) > 0 || len(result.MissingConfigurations) > 0 || len(result.Firewalls) == 0 {
		return "unknown", "flow_evidence_incomplete", nil
	}
	var decision string
	switch {
	case result.Status == access.StatusFullMatch && result.Verdict == query.VerdictAllowed:
		decision = "allow"
	case result.Status == access.StatusBlocked && result.Verdict == query.VerdictDenied:
		decision = "deny"
	default:
		// A missing allow rule, an unknown owner, or an incomplete path is not
		// proof of an explicit policy deny.
		return "unknown", "flow_evidence_incomplete", nil
	}
	if decision == w.Expected {
		return "pass", decision, nil
	}
	return "fail", decision, nil
}

func prepareFlows(watches []flowWatch, q patrol.Query) error {
	seen := map[string]bool{}
	for i, w := range watches {
		key := w.key()
		if _, err := w.request(q.Now); err != nil || seen[key] {
			return bootstrap.FieldError("firemon.patrol.targets")
		}
		seen[key] = true
		if q.Assistant {
			watches[i].Name = fmt.Sprintf("Flow-%d", i+1)
		}
	}
	return nil
}

// ReadPatrol reads local, verified physical snapshots only. It deliberately
// bypasses all CLI fallback, live resolution, cloud and planning paths.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	out := patrol.Report{Module: "firemon", Source: "physical_snapshot"}
	if op.DeviceAuthorization(ctx) != nil {
		return out, op.ErrDenied
	}
	watches, err := patrol.LoadTargets[flowWatch](ctx, q)
	if err != nil {
		return out, err
	}
	if err := prepareFlows(watches, q); err != nil {
		return out, err
	}
	if len(watches) == 0 {
		out.Gaps = append(out.Gaps, "targets_not_configured")
	}
	var current *configuration.SnapshotSet
	if q.Profile != nil {
		current, err = patrolSnapshot(ctx, q, q.After)
	}
	if current == nil || err != nil {
		out.Gaps = append(out.Gaps, "snapshot_unavailable")
		return out, ctx.Err()
	}
	// One verified scheduler receipt still names a concrete physical snapshot.
	// It need not have a predecessor to require the membership and clock checks.
	regular := q.Scheduled || q.AfterRound.Job != ""
	if regular && !matchesPatrolRound(current, q.AfterRound) {
		out.Gaps = append(out.Gaps, "invalid_receipt")
		return out, ctx.Err()
	}
	out.After = current.ID
	out.Source = "physical_" + current.Origin
	var gap string
	out.ObservedAt, gap = patrolCoverage(current, q.Now, cmp.Or(q.Profile.ConfigTTL, bootstrap.DefaultConfigTTL))
	if gap != "" {
		out.Gaps = append(out.Gaps, gap)
	}
	if !completePatrolSet(current) {
		out.Gaps = append(out.Gaps, "firewall_coverage_incomplete")
	}
	prior := priorPatrolSnapshot(ctx, q, current, gap == "", &out)
	// Imported snapshots have no device clock and cannot establish live health.
	// They still support explicitly labelled offline policy inspection.
	usable := completePatrolSet(current) && (gap == "" || gap == "import_time_only" && !regular)
	out.Coverage = map[string]int{"firewall_clusters": len(current.Inventory.Roster().Clusters()), "watched_flows": len(watches)}
	for i, name := range current.Inventory.Roster().Clusters() {
		subject := term.SingleLine(name)
		if q.Assistant {
			subject = fmt.Sprintf("FW-%d", i+1)
		}
		if err := inspectPolicy(ctx, &out, subject, name, current, prior, q.EvaluationTime(), usable, q.Assistant); err != nil {
			return out, err
		}
	}
	for _, w := range watches {
		if err := inspectFlow(ctx, &out, w, current, prior, q.EvaluationTime(), usable); err != nil {
			return out, err
		}
	}
	return out, ctx.Err()
}

func inspectFlow(ctx context.Context, out *patrol.Report, w flowWatch, current, prior *configuration.SnapshotSet, now time.Time, usable bool) error {
	var err error
	item := patrol.Item{Identity: w.key(), Verify: []string{"核对区域、路由实例、首命中策略和 NAT 转换", "取得同一源、目的、服务的变更后端到端访问结果"}, Subject: w.Name, Rule: "access." + w.Expected, Severity: cmp.Or(w.Severity, "high"), Next: "firemon.search", Status: "unknown", Summary: "固定配置或路径证据不足，无法确认访问策略"}
	item.DecisionInputs = "access.v1\x00" + w.Expected
	item.DecisionMode = "current_conditions"
	item.EvaluatedAt = now
	if w.At != "" {
		// prepareFlows has already validated the configured RFC3339 instant.
		item.EvaluatedAt, _ = time.Parse(time.RFC3339, w.At)
	}
	before := "unknown"
	if usable {
		var reason string
		item.Status, reason, err = w.check(ctx, current, now)
		if err != nil {
			return err
		}
		decision := "明确允许"
		if reason == "deny" {
			decision = "明确拒绝"
		}
		switch item.Status {
		case "unknown":
			item.Gaps = []string{reason}
			if reason == "no_matching_rule" {
				item.Summary = "固定配置未匹配到允许或明确拒绝策略，需复核"
			}
		case "pass":
			item.Summary = "固定配置" + decision + "，符合预期"
		case "fail":
			item.Summary = "固定配置" + decision + "，与预期相反"
			item.Impact, item.Unit = 1, "条关键访问流"
		}
		before, _, err = w.check(ctx, prior, now)
		if err != nil {
			return err
		}
	}
	appendPatrolItem(out, item, patrolValue(before), patrolValue(item.Status))
	return nil
}

func inspectPolicy(ctx context.Context, out *patrol.Report, subject, name string, current, prior *configuration.SnapshotSet, at time.Time, usable, assistant bool) error {
	base := patrol.Item{Identity: name, Verify: []string{"核对策略首命中及日志，索取同目标、同时间段的业务访问结果"}, Subject: subject, Rule: "policy.health", Severity: "medium", Next: "firemon.health", Status: "unknown", Summary: "配置、解析或主备证据不足，无法核实策略健康"}
	base.DecisionInputs = "policy.v1"
	base.DecisionMode = "current_conditions"
	base.EvaluatedAt = at
	if !usable {
		appendPatrolItem(out, base, -1, -1)
		return nil
	}
	after, err := reviewPolicies(ctx, current, name, at)
	if err != nil {
		return err
	}
	if after.ScoreReason() != "" {
		appendPatrolItem(out, base, -1, -1)
		return nil
	}
	before, err := reviewPolicies(ctx, prior, name, at)
	if err != nil {
		return err
	}
	for _, v := range []struct {
		rule, label, severity string
		before, after         int
	}{
		{"broad", "过宽放通策略", "high", before.Broad, after.Broad},
		{"ineffective", "无效策略", "medium", before.Ineffective, after.Ineffective},
		{"unlogged", "未启用日志的放通策略", "medium", before.NoLog, after.NoLog},
		{"unreadable", "解析异常", "medium", before.Unreadable, after.Unreadable},
	} {
		i := base
		i.Rule = "policy." + v.rule
		i.Identity = after.scope + "\x00" + v.rule
		i.Severity = v.severity
		i.Status = "pass"
		i.Summary = "固定配置未见" + v.label
		if v.after > 0 {
			i.Status = "difference"
			i.Impact, i.Unit = 1, "个防火墙集群"
			i.Summary = fmt.Sprintf("固定配置有 %d 项%s，需复核", v.after, v.label)
		}
		if before.ScoreReason() != "" {
			v.before = -1
		}
		if (before.Unreadable > 0 || after.Unreadable > 0) && v.rule != "unreadable" {
			v.before = -1
			if after.Unreadable > 0 && v.after == 0 {
				i.Status = "unknown"
				i.Summary = "存在解析异常，无法排除" + v.label
			}
		}
		if v.before >= 0 && v.rule != "unreadable" && policyDeltas(out, i, before, after, v.rule, v.label, assistant) {
			continue
		}
		appendPatrolItem(out, i, v.before, v.after)
	}
	return nil
}

func patrolValue(status string) int {
	switch status {
	case "pass":
		return 0
	case "fail":
		return 1
	}
	return -1
}

func appendPatrolItem(out *patrol.Report, item patrol.Item, before, after int) {
	item.Layer = "configuration"
	item.ObservedAt = out.ObservedAt
	if item.Status == "unknown" && len(item.Gaps) == 0 {
		item.Gaps = []string{"policy_evidence_incomplete"}
	}
	item.Evidence = []string{out.After}
	item.Change = "incomparable"
	if before >= 0 && after >= 0 {
		item.Evidence = []string{out.Before, out.After}
		switch {
		case before == 0 && after == 0:
			item.Change = "unchanged"
		case before == 0:
			item.Change = "new"
		case after == 0:
			item.Change = "resolved"
		case before > after:
			item.Change = "improved"
		case before < after:
			item.Change = "worse"
		default:
			item.Change = "persistent"
		}
	}
	out.Items = append(out.Items, item)
	out.Checked++
}
