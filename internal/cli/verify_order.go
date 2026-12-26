package cli

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/query"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/evidence"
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
	case (errors.Is(err, deploy.ErrSnapshot) || errors.Is(err, deploy.ErrArchive) || errors.Is(err, deploy.ErrObjectIndex)) && !rc.ObservedAt.IsZero():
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
		// The verified session read precedes save and close. An independent
		// replacement observation must also postdate final settlement.
		if rc.ObservedAt.After(after) {
			after = rc.ObservedAt
		}
		if rc.Record.Finished.After(after) && !m.publishedReadback(s) {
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
	if rc != nil && rc.ObjectIndex != "" && rc.ObjectIndex != deploy.Skipped && rc.ObjectIndex != deploy.Confirmed {
		_, err := catalog.NewWithCompiled(nil, catalog.CompiledConfiguration{
			DeviceID: cmp.Or(s.Member, s.Host), View: s.View, ObservationID: s.Fingerprint, Firewall: s.Firewall,
		})
		if err != nil {
			m.Issues = append(m.Issues, "当前设备观测仍无法建立对象索引")
		}
	}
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

// publishedReadback accepts only the exact observation that was journaled
// during this approved write and successfully published to this destination.
// Identity, scope and the expected fingerprint are checked by checkObservation.
func (m *memberCheck) publishedReadback(s filestore.Snapshot) bool {
	rc := m.Receipt
	if rc == nil || !rc.Settled || rc.ReportUnconfirmed || rc.Record.Unconfirmed || rc.Record.Status != apply.StatusVerified ||
		rc.Writes != deploy.Confirmed || rc.Readback != deploy.Confirmed || rc.Persistence != deploy.Confirmed ||
		rc.Record.Observed != m.Expected || !rc.ReviewDigest.Valid() || rc.ReviewDigest != m.Digest ||
		string(rc.ReviewDigest) != s.WriteReview || s.Persistence != string(deploy.Confirmed) ||
		rc.ObservedAt.IsZero() || !rc.ObservedAt.Equal(s.CollectedAt) || s.CollectedAt.Before(rc.Record.Started) {
		return false
	}
	if s.Environment != "" {
		return rc.Environment == s.Environment && rc.Archive == deploy.Confirmed
	}
	return rc.Environment == "" && rc.Snapshot == deploy.Confirmed && rc.SnapshotName == s.Device && s.Device != ""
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

// Only an explicitly optional baseline version can be normalized, and only
// when the physical receipt pins the software version seen during apply.
func (m *memberCheck) matchesVersionedReadback(s filestore.Snapshot) bool {
	if s.Firewall == nil || m.Receipt == nil || m.Receipt.LiveVersion == "" || s.Firewall.Vendor() != s.Vendor || !platform.DeploymentFor(s.Vendor).OptionalVersion {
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
