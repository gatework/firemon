package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/firemon"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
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
	Paths       []report.ObservedPath `json:"paths,omitempty"`
	Premises    []report.Premise      `json:"observed_premises,omitempty"`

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

func newVerifyCmd(o *options) *cobra.Command {
	var path, journal string
	cmd := &cobra.Command{
		Use:     "verify --order 工单文件",
		Short:   "按原访问申请、成员回执与运行配置快照复核整单",
		Long:    "逐成员核对审阅方案、写入、回读、保存或提交记录，用本地运行配置快照重查该跳申请的地址、服务和 NAT。对没有变更的参与成员，可用 --snapshot 指定工单导出后采集的新快照。只读取本地证据；可重复执行。全部满足时退出 0，仍需核实时退出 4。",
		Example: "  firemon verify --order ./plans/<摘要>.order --journal ./deploy --json",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if path == "" {
				return &usageError{errors.New("请用 --order 指定 search --plan-out 导出的整单 .order 文件")}
			}
			order, err := readOrder(cmd.Context(), path)
			if err != nil {
				return &usageError{err}
			}
			r, err := o.checkOrder(cmd.Context(), order, filepath.Dir(path), cmp.Or(journal, defaultJournalRoot(o.deps.Getenv)))
			if err != nil {
				return err
			}
			if o.json {
				err = writeJSON(cmd, r)
			} else {
				err = r.print(cmd)
			}
			if err != nil {
				return err
			}
			if !r.Verified {
				return errUndecided
			}
			return nil
		}}
	cmd.Flags().StringVar(&path, "order", "", "search --plan-out 导出的整单文件（.order）")
	cmd.Flags().StringVar(&journal, "journal", "", "执行时使用的本地回执目录（与 change --journal 相同）")
	return cmd
}

func (o *options) checkOrder(ctx context.Context, order workOrder, dir, journalRoot string) (orderCheck, error) {
	r := orderCheck{At: o.deps.Now().UTC(), Verified: true}
	var store *filestore.Store
	var snapshots []filestore.Snapshot
	var journal deploy.ReceiptReader
	if _, err := os.Stat(filepath.Join(journalRoot, "observations")); err == nil {
		store, err = bootstrap.OpenSnapshots(filepath.Join(journalRoot, "observations"))
		if err == nil {
			snapshots, err = store.List(ctx)
		}
		if err != nil {
			return r, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	if _, err := os.Stat(journalRoot); err == nil {
		j, err := filestore.OpenExecutions(journalRoot)
		if err != nil {
			return r, err
		}
		journal = j
	} else if !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	var index *backup.Directory
	if o.fixedSet != nil {
		var err error
		index, err = backup.Open(ctx, o.fixedSet.ConfigDir())
		if err != nil {
			return r, err
		}
	}
	byCluster := map[string]*memberCheck{}
	for _, member := range order.Members {
		if err := ctx.Err(); err != nil {
			return r, err
		}
		m := memberCheck{orderMember: member}
		if m.File != "" {
			m.checkReceipt(ctx, filepath.Join(dir, m.File), journal)
		}
		o.checkMemberEvidence(ctx, &m, index, store, snapshots, order.Created, r.At)
		m.Verified = len(m.Issues) == 0
		r.Verified = r.Verified && m.Verified
		r.Members = append(r.Members, m)
	}
	for i := range r.Members {
		byCluster[r.Members[i].Cluster] = &r.Members[i]
	}
	confirmed := map[int]bool{}
	for _, row := range order.Rows {
		check := row.verify(ctx, byCluster, r.At, confirmed)
		confirmed[row.Ticket.Line] = check.Verified
		r.Verified = r.Verified && check.Verified
		r.Rows = append(r.Rows, check)
	}
	return r, ctx.Err()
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
	if binding, ok := doc.Source(); ok {
		m.Zone, m.Services = binding.Zone, binding.Services
	}
	if src := doc.ObservationSource(); src.Environment != "" {
		if m.Source != (planfile.Source{}) && m.Source != src {
			m.Issues = append(m.Issues, "设备方案的采集环境、成员或视图与整单不符")
			return
		}
		m.Source = src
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

// A bound work order follows the original environment's physical observations.
// An explicitly pinned member is still checked against newer known evidence.
func (o *options) checkMemberEvidence(ctx context.Context, m *memberCheck, fixed *backup.Directory, store *filestore.Store, snapshots []filestore.Snapshot, created, now time.Time) {
	if m.Source.Environment != "" {
		target, err := netconnector.Target(m.Vendor, m.Device.Host)
		if err != nil {
			m.Issues = append(m.Issues, "无效的成员地址："+err.Error())
			return
		}
		env, err := o.environmentForSource(ctx, target, m.Vendor, m.Source)
		if err != nil {
			m.Issues = append(m.Issues, "无法确认工单的配置视图或成员："+err.Error())
			return
		}
		s, err := o.environmentObservation(ctx, env, m)
		if err != nil {
			m.Issues = append(m.Issues, "无法核实该环境的运行配置："+err.Error())
			return
		}
		if fixed == nil {
			if s.Firewall == nil {
				m.Issues = append(m.Issues, "缺少该环境成员的新鲜运行配置，请用 collect 采集或指定工单导出后采集的固定快照")
				return
			}
			m.Snapshot = s.Device
			m.checkObservation(s, snapshots, created, now)
			return
		}
		if s.Firewall != nil {
			snapshots = append(snapshots, s)
		}
	}
	if fixed != nil {
		o.checkFixedMember(ctx, fixed, m, snapshots, created, now)
	} else {
		m.checkSnapshot(ctx, store, snapshots, created, now)
	}
}

// environmentObservation uses the acquisition marker's time and digest. Import time,
// cached reads and fallback configuration cannot establish a physical observation.
func (o *options) environmentObservation(ctx context.Context, env *environmentPublication, m *memberCheck) (filestore.Snapshot, error) {
	s := filestore.Snapshot{Device: env.name() + "/" + env.member.ID, Environment: env.name(), Member: env.member.ID,
		View: env.member.Labels["view"], Host: env.member.Mgmt.String(), Vendor: m.Vendor}
	marker, err := env.read(ctx)
	if err != nil || marker.At.IsZero() {
		return s, err
	}
	if marker.Digest == "" {
		s.PendingSince = marker.At
		return s, env.pending()
	}
	a, err := archive.OpenExisting(filepath.Join(env.profile.CacheDir, "configurations"))
	if err != nil {
		return s, err
	}
	// A collector may have stored a newer physical read and stopped before
	// publishing its marker. A known newer observation invalidates the old proof.
	head, status, err := a.Status(ctx, env.key)
	if err != nil {
		return s, err
	}
	if head != nil && head.Checked.Equal(marker.At) && head.Version.Digest != marker.Digest {
		return s, env.pending()
	}
	if status != nil && status.Receipt != nil && status.Receipt.Source == cache.SourceCollected {
		for _, dim := range status.Receipt.Dimensions {
			if dim.Dimension == "configuration" && dim.ObservedAt.After(marker.At) {
				return s, env.pending()
			}
		}
	}
	// An import can become the archive head after a physical observation. The
	// marker pins the exact observed bytes, including when a newer file differs.
	raw, err := a.Get(ctx, config.Version{Digest: marker.Digest})
	if err != nil {
		return s, err
	}
	zone := cmp.Or(m.Zone, o.timezone)
	p, err := platformFor(m.Vendor, zone, m.Services)
	if err != nil {
		return s, err
	}
	loaded, err := o.parseSource(ctx, workflow.Source{Platform: p, Host: s.Host}, raw, zone)
	if err != nil {
		return s, err
	}
	s.CollectedAt, s.Persistence, s.WriteReview = marker.At, string(marker.Persistence), string(marker.Review)
	s.Firewall, s.Fingerprint, s.ServiceBook = loaded.Firewall, loaded.Firewall.Fingerprint(), p.ServiceOverrides
	return s, nil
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

func (o *options) checkFixedMember(ctx context.Context, index *backup.Directory, m *memberCheck, snapshots []filestore.Snapshot, created, now time.Time) {
	m.Snapshot = o.fixedSet.ID
	for _, row := range o.fixedSet.Manifest.Members {
		if !sameMemberHost(row.Device.Mgmt.String(), m.Device.Host) {
			continue
		}
		if src := m.Source; src.Environment != "" && (src.Environment != o.fixedSet.Manifest.Environment || src.Member != row.Device.ID || src.View != row.Device.Labels["view"]) {
			m.Issues = append(m.Issues, "快照采集环境、物理成员标识或配置视图与工单不符")
			return
		}
		loaded, platform, err := o.readMember(ctx, index, row)
		if err != nil {
			m.Issues = append(m.Issues, "快照中的设备配置无法核实："+err.Error())
			return
		}
		s := filestore.Snapshot{Device: o.fixedSet.ID, Host: row.Device.Mgmt.String(), Vendor: platform.Vendor, CollectedAt: loaded.Evidence.CollectedAt, Fingerprint: loaded.Firewall.Fingerprint(), Firewall: loaded.Firewall, ServiceBook: platform.ServiceOverrides}
		m.checkObservation(s, snapshots, created, now)
		return
	}
	m.Issues = append(m.Issues, "指定快照缺少该物理成员")
}

func (m *memberCheck) checkObservation(s filestore.Snapshot, snapshots []filestore.Snapshot, created, now time.Time) {
	if s.Environment != "" && (s.Environment != m.Source.Environment || s.Member != m.Source.Member || s.View != m.Source.View) {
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
	if m.Receipt != nil && m.Receipt.ObservedAt.After(after) {
		after = m.Receipt.ObservedAt
	}
	m.Observed, m.ObservedAt = s.Fingerprint, s.CollectedAt
	if s.File != "" || s.CollectedAt.IsZero() || s.CollectedAt.Before(after) || s.CollectedAt.After(now) {
		m.Issues = append(m.Issues, "需要在工单导出及执行回读后采集的成员运行配置")
		return
	}
	for _, other := range snapshots {
		if other.Environment != "" && (other.Environment != m.Source.Environment || other.Member != m.Source.Member || other.View != m.Source.View) {
			continue
		}
		if other.Device == s.Device || !sameMemberHost(other.Host, s.Host) {
			continue
		}
		// A pending write or a conflicting, newer observation at the same
		// physical address invalidates an otherwise successful named readback.
		if !other.PendingSince.IsZero() && !other.PendingSince.Before(s.CollectedAt) ||
			other.File == "" && !other.CollectedAt.Before(s.CollectedAt) && (other.Vendor != s.Vendor || other.Fingerprint != s.Fingerprint) {
			m.Issues = append(m.Issues, "同一管理地址的快照 "+other.Device+" 有更新或冲突的设备证据，请重新采集并核实")
			return
		}
	}
	m.observation = s
	matched := evidence.Digest(s.Fingerprint) == m.Expected || m.matchesVersionedReadback(s)
	if !matched {
		m.Issues = append(m.Issues, "运行配置指纹与工单预期不符")
	}
	// A collection may repair only the local publication of this same write.
	// A different interruption cannot inherit an older save acknowledgement.
	rc := m.Receipt
	m.ArchiveRecovered = matched && rc != nil && rc.Environment != "" && rc.Archive != deploy.Confirmed &&
		rc.Writes == deploy.Confirmed && rc.Persistence == deploy.Confirmed && rc.ReviewDigest.Valid() && string(rc.ReviewDigest) == s.WriteReview
	if m.File != "" && !m.ArchiveRecovered && s.Persistence != "" && s.Persistence != string(deploy.Confirmed) && s.Persistence != string(deploy.Skipped) {
		m.Issues = append(m.Issues, "该成员最新观测的保存或提交状态仍待核实")
	}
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
	if name := m.Device.Evidence.Snapshot; name != "" {
		return name, nil
	}
	var name string
	for _, s := range snapshots {
		if m.Vendor != s.Vendor || !sameMemberHost(s.Host, m.Device.Host) {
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
		c.Paths, c.Premises = report.ObservedAccess(m.Cluster, policy)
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
		p.f("\n%s　%s\n  基线 %.16s　预期 %.16s\n", m.Device.Label(), label(m.Verified), m.Device.Evidence.Fingerprint, m.Expected)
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

func printObservedPath(p *printer, path report.ObservedPath) {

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
			p.f("      NAT 规则 %s 可能命中，转换待核实\n", n.Rule)
			continue
		}
		table := ""
		if n.VirtualRouter != "" && n.VirtualRouter != path.VirtualRouter {
			table = "　虚拟路由器 " + n.VirtualRouter
		}
		if n.Exempt {
			p.f("      NAT 豁免 %s（第 %d 条）　%s%s\n", n.Rule, n.Position, trafficText(n.Traffic), table)
			continue
		}
		p.f("      %s %s（第 %d 条）　%s%s\n", text(natSideText, n.Side, n.Side.String()), n.Rule, n.Position, n.Translated, table)
	}
	for _, d := range path.Decisions {
		if len(d.Possible) > 0 {
			p.f("      %s　可能命中策略 %s；后续判定 %s　%s\n", outcomeMark(d.Outcome), strings.Join(d.Possible, "、"), decisionLabel(d), trafficText(d.Traffic))
			continue
		}
		label := decisionLabel(d)
		if d.Rule != "" {
			label = outcomeMark(d.Outcome) + "　" + label
		}
		p.f("      %s　%s\n", label, trafficText(d.Traffic))
	}
}
