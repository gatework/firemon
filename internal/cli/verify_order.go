package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/term"

	"github.com/gatework/firemon"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/query"
)

type memberCheck struct {
	orderMember
	ArchiveRecovered bool            `json:"archive_recovered,omitempty"`
	Snapshot         string          `json:"snapshot,omitempty"`
	Observed         string          `json:"observed,omitempty"`
	ObservedAt       time.Time       `json:"observed_at,omitzero"`
	Receipt          *deploy.Receipt `json:"receipt,omitempty"`
	Verified         bool            `json:"verified"`
	Issues           []string        `json:"issues,omitempty"`
	observation      filestore.Snapshot
}

type scopeCheck struct {
	Member      string                `json:"member"`
	Verdict     query.Verdict         `json:"policy_verdict,omitzero"`
	NAT         *design.NATIntent     `json:"requested_nat,omitempty"`
	NATVerified *bool                 `json:"nat_verified,omitempty"`
	NATIssue    string                `json:"nat_issue,omitempty"`
	Paths       []access.ObservedPath `json:"paths,omitempty"`
	Premises    []access.Premise      `json:"observed_premises,omitempty"`

	Traffic  string `json:"traffic,omitempty"`
	Cluster  string `json:"cluster"`
	Verified bool   `json:"verified"`
	Reason   string `json:"reason"`
}

type ticketCheck struct {
	orderRow
	PendingLines []int        `json:"pending_prerequisite_lines,omitempty"`
	Checks       []scopeCheck `json:"checks"`
	Verified     bool         `json:"verified"`
}

type orderCheck struct {
	At       time.Time     `json:"verified_at"`
	Verified bool          `json:"verified"`
	Members  []memberCheck `json:"members"`
	Rows     []ticketCheck `json:"tickets"`
}

func (row orderRow) verify(ctx context.Context, members map[string]*memberCheck, at time.Time, confirmed map[int]bool) ticketCheck {
	c := ticketCheck{orderRow: row, Verified: true}
	for _, h := range row.Hops {
		m := members[h.Cluster]
		if len(h.Intents) == 0 {
			c.Checks = append(c.Checks, scopeCheck{Cluster: h.Cluster, Member: m.Device.Label(), Reason: "缺少该跳的审阅范围"})
			c.Verified = false
		}
		for _, in := range h.Intents {
			check := m.checkAccess(ctx, in, at)
			c.Checks = append(c.Checks, check)
			c.Verified = c.Verified && m.Verified && check.Verified
		}
	}
	for _, s := range row.Inside {
		m := members[s.Cluster]
		c.Checks = append(c.Checks, scopeCheck{Cluster: s.Cluster, Member: m.Device.Label(), Traffic: s.Traffic, Verified: m.Verified, Reason: "原审阅清单登记为同侧流量（" + s.Zone + "），按成员配置指纹复核"})
		c.Verified = c.Verified && m.Verified
	}
	for _, line := range row.DependencyLines {
		if !confirmed[line] {
			c.PendingLines = append(c.PendingLines, line)
			c.Verified = false
		}
	}
	return c
}

func (m *memberCheck) checkReceipt(ctx context.Context, path string, journal deploy.ReceiptReader) {
	doc, err := loadOrderPlan(ctx, path)
	if err != nil {
		m.Issues = append(m.Issues, "设备方案无法读取或校验："+err.Error())
		return
	}
	if doc.Digest() != m.Digest || doc.Expected() != m.Expected || string(doc.Baseline()) != m.Device.Evidence.Fingerprint ||
		doc.Vendor() != m.Vendor || !sameMemberHost(doc.Target().Mgmt.String(), m.Device.Host) {
		m.Issues = append(m.Issues, "设备方案的目标、基线、摘要或预期配置与整单不符")
		return
	}
	if src := doc.ObservationSource(); src != (planfile.Source{}) {
		if m.Source != (planfile.Source{}) && m.Source != src {
			m.Issues = append(m.Issues, "设备方案的采集环境、成员或视图与整单不符")
			return
		}
		m.Source = src
	}
	if b, ok := doc.Source(); ok {
		if m.TimeZone != "" && (m.TimeZone != b.TimeZone || !maps.EqualFunc(m.ServiceOverrides, b.ServiceOverrides, slices.Equal[[]firemon.ServiceEntry])) {
			m.Issues = append(m.Issues, "整单的解析时区或预定义服务与已审阅的设备方案不符")
			return
		}
		m.TimeZone, m.ServiceOverrides = b.TimeZone, b.ServiceOverrides
	}
	if journal != nil {
		rc, found, err := deploy.PreviousReview(ctx, journal, doc)
		if found {
			m.Receipt = &rc
		}
		if issue := receiptIssue(rc, err); issue != "" {
			m.Issues = append(m.Issues, issue)
			return
		}
		if found {
			return
		}
	}
	m.Issues = append(m.Issues, "没有本次设备方案的执行回执")
}

// A later member observation can supply a missing local readback file. The
// original receipt remains authoritative for physical writes and persistence.
func receiptIssue(rc deploy.Receipt, err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, deploy.ErrReviewMismatch):
		return "该成员的执行记录来自另一份审阅方案，请核对变更工单"
	case errors.Is(err, deploy.ErrUnconfirmedExecution):
		if rc.CandidateBatch {
			return candidateProgress(rc)
		}
		return "设备执行未完整确认，请核对执行记录、运行配置及保存或提交结果"
	case (errors.Is(err, deploy.ErrSnapshot) || errors.Is(err, deploy.ErrArchive)) && !rc.ObservedAt.IsZero():
		return ""
	default:
		return "执行证据待核验：" + err.Error()
	}
}

func sameMemberHost(a, b string) bool {
	left, e1 := netip.ParseAddr(a)
	right, e2 := netip.ParseAddr(b)
	return e1 == nil && e2 == nil && left.Unmap() == right.Unmap()
}

func (m *memberCheck) checkSnapshot(ctx context.Context, store *filestore.Store, snapshots []filestore.Snapshot, created, now time.Time) {
	if store == nil {
		m.Issues = append(m.Issues, "缺少成员快照，请采集该物理设备")
		return
	}
	name, err := m.snapshotName(snapshots)
	if err != nil {
		m.Issues = append(m.Issues, err.Error())
		return
	}
	m.Snapshot = name
	s, err := store.Load(ctx, name)
	if err != nil {
		m.Issues = append(m.Issues, "快照无法用于复核："+err.Error())
		return
	}
	m.checkObservation(s, snapshots, created, now)
}

func (m *memberCheck) checkObservation(s filestore.Snapshot, snapshots []filestore.Snapshot, created, now time.Time) {
	if !m.sameScope(s) {
		m.Issues = append(m.Issues, "观测环境、物理成员标识或配置视图与工单不符")
		return
	}
	if s.Vendor != m.Vendor || !sameMemberHost(s.Host, m.Device.Host) {
		m.Issues = append(m.Issues, "快照厂商或管理地址与工单成员不符")
		return
	}
	if !s.PendingSince.IsZero() {
		m.Issues = append(m.Issues, "成员可能已被写入，请重新采集运行配置")
		return
	}
	after := created
	if rc := m.Receipt; rc != nil {
		// Published receipts can omit both timestamps. The order time always
		// bounds freshness; use every later timestamp the receipt actually records.
		if rc.ObservedAt.After(after) {
			after = rc.ObservedAt
		}
		if rc.Record.Finished.After(after) {
			after = rc.Record.Finished
		}
	}
	m.Observed, m.ObservedAt = s.Fingerprint, s.CollectedAt
	if s.File != "" || s.CollectedAt.IsZero() || s.CollectedAt.Before(after) || s.CollectedAt.After(now) {
		m.Issues = append(m.Issues, "需要工单导出及执行回读后的设备观测，请采集成员运行配置")
		return
	}
	if issue := m.checkAliases(&s, snapshots); issue != "" {
		m.Issues = append(m.Issues, issue)
		return
	}
	m.observation = s
	matched := evidence.Digest(s.Fingerprint) == m.Expected || m.matchesVersionedReadback(s)
	if !matched {
		m.Issues = append(m.Issues, "运行配置指纹与工单预期不符")
	}

	rc := m.Receipt
	if rc != nil && rc.Environment != "" && rc.Archive != deploy.Confirmed {
		m.ArchiveRecovered = matched && m.sameWrite(s)
		if !m.ArchiveRecovered {
			m.Issues = append(m.Issues, "缺少同一物理成员和审阅写入的环境归档补证")
		}
	}
	if !m.ArchiveRecovered && pendingPersistence(s) {
		m.Issues = append(m.Issues, "该成员最新观测的保存或提交状态仍待核实")
	}
}

func (m *memberCheck) sameScope(s filestore.Snapshot) bool {
	return s.Environment == m.Source.Environment && s.Member == m.Source.Member && s.View == m.Source.View
}

func pendingPersistence(s filestore.Snapshot) bool {
	return s.Persistence != "" && s.Persistence != string(deploy.Confirmed) && s.Persistence != string(deploy.Skipped)
}

func (m *memberCheck) sameWrite(s filestore.Snapshot) bool {
	rc := m.Receipt
	return rc != nil && rc.Environment != "" && rc.Environment == s.Environment && m.sameScope(s) &&
		rc.Writes == deploy.Confirmed && rc.Readback == deploy.Confirmed && rc.Persistence == deploy.Confirmed &&
		!rc.ObservedAt.IsZero() && rc.ReviewDigest.Valid() && string(rc.ReviewDigest) == s.WriteReview
}

// A newer pending write or conflicting observation invalidates an older read.
// A pinned set may corroborate a publication at the very same observation.
func (m *memberCheck) checkAliases(s *filestore.Snapshot, snapshots []filestore.Snapshot) string {
	for _, other := range snapshots {
		if other.Device == s.Device || !sameMemberHost(other.Host, s.Host) || other.Environment != "" && !m.sameScope(other) {
			continue
		}
		pending := !other.PendingSince.IsZero() && !other.PendingSince.Before(s.CollectedAt)
		if !pending && (other.File != "" || other.CollectedAt.Before(s.CollectedAt)) {
			continue
		}
		if pending || other.Vendor != s.Vendor || other.Fingerprint != s.Fingerprint || pendingPersistence(other) && !m.sameWrite(other) {
			return "同一管理地址的快照 " + other.Device + " 有更新或冲突的设备证据，请重新采集并核实"
		}
		if s.WriteReview == "" && other.CollectedAt.Equal(s.CollectedAt) && m.sameWrite(other) {
			s.WriteReview = other.WriteReview
		}
	}
	return ""
}

// A PAN-OS set-format plan may omit the version. Accept that normalization
// only when the physical receipt pins the software version seen during apply.
func (m *memberCheck) matchesVersionedReadback(s filestore.Snapshot) bool {
	if s.Firewall == nil || m.Receipt == nil || m.Receipt.LiveVersion == "" || s.Vendor != firemon.VendorPaloAlto {
		return false
	}
	cfg := s.Firewall.Config()
	if cfg.Version != m.Receipt.LiveVersion {
		return false
	}
	cfg.Version = ""
	fw, err := firemon.Compile(cfg)
	return err == nil && evidence.Digest(fw.Fingerprint()) == m.Expected
}

func (m *memberCheck) snapshotName(snapshots []filestore.Snapshot) (string, error) {
	if m.Receipt != nil && m.Receipt.SnapshotName != "" {
		return m.Receipt.SnapshotName, nil
	}
	if name := cmp.Or(m.Source.Snapshot, m.Device.Evidence.Snapshot); name != "" {
		return name, nil
	}
	var name string
	for _, s := range snapshots {
		if m.Vendor != s.Vendor || !sameMemberHost(s.Host, m.Device.Host) || !m.sameScope(s) {
			continue
		}
		if name != "" {
			return "", errors.New("同一管理地址对应多个快照，需核实本次成员回读")
		}
		name = s.Device
	}
	if name == "" {
		return "", errors.New("未找到该物理成员的快照，请采集该设备")
	}
	return name, nil
}

func (m *memberCheck) checkAccess(ctx context.Context, in design.Intent, at time.Time) scopeCheck {
	src, dst, svc := in.Src.String(), in.Dst.String(), in.Service.String()
	if len(in.DstDomains) > 0 {
		dst = strings.Join(in.DstDomains, "、")
	}
	if len(in.Applications) > 0 {
		svc += " " + strings.Join(in.Applications, "、")
	}
	c := scopeCheck{Cluster: m.Cluster, Member: m.Device.Label(), Traffic: src + " → " + dst + " " + svc, NAT: in.NAT}
	s := m.observation
	if s.Firewall == nil {
		c.Reason = "缺少可复核的运行配置"
		return c
	}
	p, err := bootstrap.Lookup(m.Vendor, s.Firewall.Location(), s.ServiceBook)
	if err != nil {
		c.Reason = err.Error()
		return c
	}
	planner := design.New(s.Firewall, design.Options{Capabilities: p.Capabilities, Now: func() time.Time { return at }})
	policy, natIssue, err := planner.ObserveAccess(ctx, in)
	if err != nil {
		c.Reason = zhReason(err.Error())
		return c
	}
	if in.NAT != nil && in.NAT.Mode != design.NATModeUnset {
		proven := natIssue == "" && policy != nil
		c.NATVerified = &proven
	}
	if natIssue != "" {
		c.NATIssue = zhReason(natIssue)
	}
	if policy != nil {
		c.Paths, c.Premises = access.ObservedAccess(m.Cluster, policy)
		c.Verdict = policy.Verdict
	}
	switch {
	case c.NATIssue != "":
		c.Reason = "申请的 NAT 尚待核验"
	case policy == nil:
		c.Reason = "缺少访问路径依据"
	case len(policy.UnknownZones) > 0:
		c.Reason = "运行配置缺少区域 " + strings.Join(policy.UnknownZones, "、")
	case policy.Incomplete:
		c.Reason = "查询预算仅覆盖部分流量"
	case policy.ZonesNeeded && (policy.Unplaced || in.Strict):
		c.Reason = "透明转发区域待核实"
	case !policy.Unrouted.IsEmpty():
		c.Reason = "目的地址缺少路由 " + policy.Unrouted.String()
	default:
		c.Verified = policy.Verdict == query.VerdictAllowed
		c.Reason = "访问" + text(verdictText, policy.Verdict, "待核实")
	}
	return c
}

func (r orderCheck) print(cmd *cobra.Command) error {
	p := &printer{w: cmd.OutOrStdout()}
	label := func(ok bool) string {
		if ok {
			return "已核实"
		}
		return "待核验"
	}
	p.f("整单复核　%s\n", label(r.Verified))
	for _, m := range r.Members {
		p.f("\n%s　%s\n  基线 %.16s　预期 %.16s\n", term.SingleLine(m.Device.Label()), label(m.Verified), m.Device.Evidence.Fingerprint, m.Expected)
		if m.Observed != "" {
			p.f("  观测 %.16s　%s　%s\n", m.Observed, m.ObservedAt.Format(time.RFC3339), m.Snapshot)
		}
		if m.ArchiveRecovered {
			p.f("  环境归档已由该成员后续采集补证，原执行回执保留当时的发布结果\n")
		}
		if m.Receipt != nil {
			p.f("  写入 %s　回读 %s　保存或提交 %s\n", deploymentPhase(m.Receipt.Writes), deploymentPhase(m.Receipt.Readback), deploymentPhase(m.Receipt.Persistence))
		}
		for _, s := range m.Issues {
			p.f("  %s\n", s)
		}
	}
	for _, row := range r.Rows {
		t := row.Ticket
		p.f("\n%s　%s → %s　%s　%s\n", cmp.Or(t.ID, fmt.Sprintf("第 %d 行", t.Line)), t.Src, t.Dst, t.Service, label(row.Verified))
		if len(row.Premises) > 0 {
			p.f("  审阅前提 %s\n", premisesShort(row.Premises))
		}
		if len(row.DependsOn) > 0 {
			p.f("  前序工单 %s\n", strings.Join(row.DependsOn, "、"))
		}
		if len(row.PendingLines) > 0 {
			p.f("  待核验的前序工单行 %v\n", row.PendingLines)
		}
		for _, c := range row.Checks {
			c.print(p)
		}
	}
	return p.err
}

func (c scopeCheck) print(p *printer) {
	p.f("  %s　%s　%s\n", cmp.Or(c.Member, c.Cluster), c.Traffic, c.Reason)
	if n := c.NAT; n != nil {
		target := ""
		if n.Address.IsValid() {
			target = " " + n.Address.String()
		}
		if n.Port != 0 {
			target += " 端口 " + itoa(int(n.Port))
		}
		if n.Interface != "" {
			target += " 出接口 " + n.Interface
		}
		switch n.Mode {
		case design.NATModeSource:
			p.f("    申请源转换%s\n", target)
		case design.NATModeDestination:
			p.f("    申请目的转换%s\n", target)
		case design.NATModeStatic:
			p.f("    申请静态映射%s\n", target)
		case design.NATModeUnset:
		}
	}
	if c.NATIssue != "" {
		p.f("    %s\n", c.NATIssue)
	}
	for _, path := range c.Paths {
		printObservedPath(p, path)
	}
	if len(c.Premises) > 0 {
		p.f("    运行配置判定前提 %s\n", premisesShort(c.Premises))
	}
}

func printObservedPath(p *printer, path access.ObservedPath) {

	p.f("    %s", zonePair(path.From, path.To))
	if path.VirtualRouter != "" {
		p.f("　虚拟路由器 %s", path.VirtualRouter)
	}
	p.f("\n")
	if path.AfterDNAT != nil {
		p.f("      入站  %s\n      转换后  %s\n", trafficText(path.Arrival.String()), trafficText(path.AfterDNAT.String()))
	}
	for _, n := range path.NAT {
		if n.Uncertain {
			p.f("      NAT 规则 %s 可能命中，转换待核实\n", n.RuleID)
			continue
		}
		table := ""
		if n.VirtualRouter != "" && n.VirtualRouter != path.VirtualRouter {
			table = "　虚拟路由器 " + n.VirtualRouter
		}
		if n.Exempt {
			p.f("      NAT 豁免 %s（第 %d 条）　%s%s\n", n.RuleID, n.RuleNumber, trafficText(n.Traffic), table)
			continue
		}
		p.f("      %s %s（第 %d 条）　%s%s\n", text(natSideText, n.Side, n.Side.String()), n.RuleID, n.RuleNumber, n.Translated, table)
	}
	for _, d := range path.Decisions {
		if len(d.Possible) > 0 {
			p.f("      %s　可能命中策略 %s；后续判定 %s　%s\n", outcomeMark(d.Outcome), strings.Join(d.Possible, "、"), decisionLabel(d), trafficText(d.Traffic))
			continue
		}
		label := decisionLabel(d)
		if d.RuleID != "" {
			label = outcomeMark(d.Outcome) + "　" + label
		}
		p.f("      %s　%s\n", label, trafficText(d.Traffic))
	}
}
