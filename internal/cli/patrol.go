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
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/health"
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
	return query.Request{Src: traffic.NewAddressSet(netip.PrefixFrom(src, 32)), Dst: traffic.NewAddressSet(netip.PrefixFrom(dst, 32)), Service: service, Strict: true, At: at}, nil
}

func (w flowWatch) check(ctx context.Context, s *configuration.SnapshotSet, at time.Time) (string, error) {
	if s == nil {
		return "unknown", nil
	}
	req, err := w.request(at)
	if err != nil {
		return "", err
	}
	result, err := access.NewAnalyzer(s.Inventory).Evaluate(ctx, req)
	if err != nil {
		return "", err
	}
	if result.NeedsReview || len(result.CoverageGaps) > 0 || len(result.MissingConfigurations) > 0 || len(result.Firewalls) == 0 {
		return "unknown", nil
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
		return "unknown", nil
	}
	if decision == w.Expected {
		return "pass", nil
	}
	return "fail", nil
}

func prepareFlows(watches []flowWatch, q patrol.Query) error {
	seen := map[string]bool{}
	for i, w := range watches {
		key := w.Src + " " + w.Dst + " " + w.Service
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
	if q.Scheduled && !matchesPatrolRound(current, q.AfterRound) {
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
	usable := completePatrolSet(current) && (gap == "" || gap == "import_time_only" && !q.Scheduled)
	for i, name := range current.Inventory.Roster().Clusters() {
		subject := term.SingleLine(name)
		if q.Assistant {
			subject = fmt.Sprintf("FW-%d", i+1)
		}
		if err := inspectPolicy(ctx, &out, subject, name, current, prior, q.Now, usable); err != nil {
			return out, err
		}
	}
	for _, w := range watches {
		if err := inspectFlow(ctx, &out, w, current, prior, q.Now, usable); err != nil {
			return out, err
		}
	}
	return out, ctx.Err()
}

func inspectFlow(ctx context.Context, out *patrol.Report, w flowWatch, current, prior *configuration.SnapshotSet, now time.Time, usable bool) error {
	var err error
	item := patrol.Item{Subject: w.Name, Rule: "access." + w.Expected, Severity: cmp.Or(w.Severity, "high"), Next: "firemon.search", Status: "unknown", Summary: "固定配置或路径证据不足，无法确认访问策略"}
	before := "unknown"
	if usable {
		item.Status, err = w.check(ctx, current, now)
		if err != nil {
			return err
		}
		switch item.Status {
		case "pass":
			item.Summary = "固定配置的访问判定符合预期"
		case "fail":
			item.Summary = "固定配置的访问判定与预期相反"
			item.Impact, item.Unit = 1, "条关键访问流"
		}
		before, err = w.check(ctx, prior, now)
		if err != nil {
			return err
		}
	}
	appendPatrolItem(out, item, patrolValue(before), patrolValue(item.Status))
	return nil
}

func inspectPolicy(ctx context.Context, out *patrol.Report, subject, name string, current, prior *configuration.SnapshotSet, at time.Time, usable bool) error {
	base := patrol.Item{Subject: subject, Rule: "policy.health", Severity: "medium", Next: "firemon.health", Status: "unknown", Summary: "配置、解析或主备证据不足，无法核实策略健康"}
	if !usable {
		appendPatrolItem(out, base, -1, -1)
		return nil
	}
	after, err := policyCounts(ctx, current, name, at)
	if err != nil {
		return err
	}
	if after.ScoreReason() != "" {
		appendPatrolItem(out, base, -1, -1)
		return nil
	}
	before, err := policyCounts(ctx, prior, name, at)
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
		appendPatrolItem(out, i, v.before, v.after)
	}
	return nil
}

func policyCounts(ctx context.Context, s *configuration.SnapshotSet, name string, at time.Time) (health.Counts, error) {
	if s == nil {
		return health.Counts{}, nil
	}
	fw := s.Inventory.Firewall(name)
	if fw == nil || len(fw.EvaluationGaps()) > 0 {
		return health.Counts{}, nil
	}
	review, err := converge.AnalyzeContext(ctx, fw, converge.Options{Now: func() time.Time { return at }})
	if err != nil {
		return health.Counts{}, err
	}
	return health.CountsOf(fw, review), nil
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
