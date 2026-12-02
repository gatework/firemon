package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	netinv "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func newOrderCmd(o *options) *cobra.Command {
	group := &cobra.Command{Use: "order", Short: "复核整张访问工单及参与设备的证据"}
	cmd := &cobra.Command{
		Use: "verify FILE", Short: "按原请求、物理成员回执与本地运行配置复核整单",
		Long:    "读取 search --plan-out 导出的 .order。逐跳核对访问、NAT、前序依赖以及设备写入、回读和保存或提交回执。可指定变更后采集的配置快照。全部核实返回 0，证据待核实返回 4。\n从 v0.14.0 迁移时，将 verify --order FILE 改为 order verify FILE。保留原整单、成员方案和执行目录，可用 --journal DIR 指定旧回执。",
		Example: "  firemon order verify ./plans/ORDER.order --environment lab --snapshot ID --json",
		Args:    usageArgs(cobra.ExactArgs(1)),
		RunE:    func(cmd *cobra.Command, args []string) error { return o.verifyOrder(cmd, args[0]) },
	}
	cmd.Flags().String("journal", "", "执行时使用的本地回执目录")
	group.AddCommand(cmd)
	return group
}

func (o *options) verifyOrder(cmd *cobra.Command, path string) error {
	order, err := readOrder(cmd.Context(), path)
	if err != nil {
		return &usageError{err}
	}
	if order.Environment != "" && order.Environment != o.orderEnvironment() {
		return &usageError{errors.New("所选环境与工单来源不一致")}
	}
	journal, _ := cmd.Flags().GetString("journal")
	r, err := o.checkOrder(cmd.Context(), order, filepath.Dir(path), cmp.Or(journal, filepath.Join(o.toolDir, "deploy")))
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
}

func (o *options) orderEnvironment() string {
	if o.fixedSet != nil {
		return o.fixedSet.Manifest.Environment
	}
	if o.profile != nil {
		return o.profile.Name
	}
	return ""
}

func (o *options) orderIdentity(host string) (device.Device, bool) {
	for _, row := range o.fleetEvidence {
		if sameMemberHost(row.identity.Mgmt.String(), host) {
			return row.identity, true
		}
	}
	if row := o.evidence; row != nil && sameMemberHost(row.identity.Mgmt.String(), host) {
		return row.identity, true
	}
	return device.Device{}, false
}

// orderEvidence reads the fixed set, environment archive and local journal
// without dialing a device or initializing any stores.
type orderEvidence struct {
	book      firemon.ServiceBook
	set       *snapshot.Set
	archive   *archive.Archive
	inventory *device.Inventory
	profile   *nbootstrap.Environment
	journal   *filestore.Store
	snapshots []filestore.Snapshot
}

// Opening observations during verification must not initialize a missing
// journal or a parsed-cache directory in an older journal.
type existingObservationFiles struct{ netconnector.PrivateFiles }

func (existingObservationFiles) PrepareDirectory(path string) error { return disk.CheckPrivate(path) }

func (o *options) orderEvidence(ctx context.Context, journal string) (s orderEvidence, err error) {
	s.book, err = o.serviceBook()
	if err != nil {
		return s, err
	}
	s.journal, err = filestore.New(filepath.Join(journal, "observations"), existingObservationFiles{})
	if err == nil {
		s.snapshots, err = s.journal.List(ctx)
		if err != nil {
			return s, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	if o.fixedSet != nil {
		s.set = o.fixedSet
		return s, nil
	}
	if o.profile == nil {
		return s, nil
	}
	s.profile = o.profile
	s.inventory, err = netinv.ReadFile(ctx, o.profile.Inventory)
	if err != nil {
		return s, err
	}
	s.archive, err = archive.OpenExisting(filepath.Join(o.profile.CacheDir, "configurations"))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return s, err
}

func (m orderMember) matches(d device.Device) bool {
	return m.matchesObserved(d) && (m.Source.Environment == "" || d.Labels["view"] == m.Source.View)
}

func (s orderEvidence) observation(ctx context.Context, o *options, m orderMember) (workflow.Loaded, bootstrap.Platform, error) {
	var empty workflow.Loaded
	var platform bootstrap.Platform
	obs, err := s.config(ctx, m)
	if err != nil {
		return empty, platform, err
	}
	reader := *o
	reader.device.host = m.Device.Host
	reader.toolDir = "" // Verification parses in memory.
	book := m.Services
	if m.Timezone != "" && !reader.timezoneExplicit {
		reader.timezone, reader.timezoneDefault = m.Timezone, false
	}
	if o.book != "" {
		book = s.book
	}
	platform, err = platformFor(m.Vendor, reader.timezone, book)
	if err != nil {
		return empty, platform, err
	}
	loaded, platform, err := reader.parseObservation(ctx, platform, obs, &readEvidence{})
	if err == nil && s.set != nil {
		loaded.Evidence.Source, loaded.Evidence.SnapshotID = "snapshot", s.set.ID
	}
	return loaded, platform, err
}

func (s orderEvidence) config(ctx context.Context, m orderMember) (archive.Observation, error) {
	var empty archive.Observation
	ip, err := netip.ParseAddr(m.Device.Host)
	if err != nil {
		return empty, err
	}
	if s.set != nil {
		raw, row, err := s.set.ReadConfig(ctx, ip)
		if err != nil {
			return empty, err
		}
		if !m.matches(row.Device) || m.Source.Environment != "" && s.set.Manifest.Environment != m.Source.Environment {
			return empty, errors.New("固定快照中的物理成员或视图与工单不符")
		}
		if row.TimeBasis != "observation" {
			return empty, errors.New("配置缺少设备观测时间")
		}
		return archive.Observation{Text: raw, RecordedAt: row.ObservedAt, Cached: true}, nil
	}
	return s.archived(ctx, m, ip)
}

var errNoOrderObservation = errors.New("缺少该成员的设备采集回执或执行回读")

func (s orderEvidence) archived(ctx context.Context, m orderMember, ip netip.Addr) (archive.Observation, error) {
	var empty archive.Observation
	if s.inventory == nil {
		return empty, errNoOrderObservation
	}
	d, ok := s.inventory.ByAddr(ip.Unmap())
	if !ok || !m.matches(d) || m.Source.Environment != "" && m.Source.Environment != s.profile.Name {
		return empty, errors.New("设备清单身份或视图与工单不符")
	}
	publication := newEnvironmentPublication(s.profile, d)
	if err := publication.beforeRead(ctx, cache.ModeOffline); err != nil {
		return empty, err
	}
	if s.archive == nil {
		return empty, errNoOrderObservation
	}
	obs, err := s.archive.Observe(ctx, d, d.Labels["view"], cache.ModeOffline, time.Hour, nil)
	if errors.Is(err, archive.ErrNotFound) {
		// An absent member can use its journal readback. A broken object or
		// a failed first collection is evidence of a different condition.
		_, _, statusErr := s.archive.Status(ctx, publication.key)
		if errors.Is(statusErr, archive.ErrNotFound) {
			return empty, errNoOrderObservation
		}
	}
	if err != nil {
		return empty, err
	}
	phase, err := publication.checkRead(ctx, obs, nil)
	if err != nil {
		return empty, err
	}
	if phase != "" && phase != deploy.Skipped && phase != deploy.Confirmed {
		return empty, errors.New("该成员采集回执的保存或提交状态仍待核实")
	}
	if obs.Attempt == nil {
		return empty, errNoOrderObservation
	} // An imported backup has no collection receipt.
	if obs.Attempt.Failed() || obs.Attempt.Receipt == nil || obs.Attempt.Receipt.Source != cache.SourceCollected ||
		!m.matchesObserved(obs.Attempt.Receipt.Device) || !collectedAt(obs.Attempt.Receipt, obs.RecordedAt) {
		return empty, errors.New("缺少与当前配置时间相符的设备采集回执")
	}
	return obs, nil
}

func (m orderMember) matchesObserved(d device.Device) bool {
	// Archive keys already bind the configuration view; collection receipts
	// only contain the stable ID, platform and address.
	return sameMemberHost(d.Mgmt.String(), m.Device.Host) && d.Platform == m.Vendor.PlatformKey() && (m.Source.Member == "" || d.ID == m.Source.Member)
}

func collectedAt(r *cache.Receipt, at time.Time) bool {
	for _, dim := range r.Dimensions {
		if dim.Dimension == "configuration" && dim.Status == evidence.StatusComplete && dim.ObservedAt.Equal(at) {
			return true
		}
	}
	return false
}

func (o *options) checkOrder(ctx context.Context, order workOrder, dir, journal string) (orderCheck, error) {
	r := orderCheck{At: o.deps.Now().UTC(), Verified: true}
	src, err := o.orderEvidence(ctx, journal)
	if err != nil {
		return r, err
	}
	history, err := filestore.OpenReceiptHistory(journal)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	var receipts deploy.ReceiptReader
	if history != nil {
		receipts = history
	}
	byCluster := make(map[string]*memberCheck, len(order.Members))
	for _, member := range order.Members {
		if err := ctx.Err(); err != nil {
			return r, err
		}
		m := memberCheck{orderMember: member}
		if member.File != "" {
			m.checkReceipt(ctx, filepath.Join(dir, member.File), receipts)
		}
		if history != nil {
			ip, _ := netip.ParseAddr(member.Device.Host)
			id, err := workflow.PendingAttempt(ctx, journal, ip)
			if err != nil {
				return r, err
			}
			if id != "" {
				m.Issues = append(m.Issues, fmt.Sprintf("该成员仍有待核对的执行 %s", id))
			}
		}
		src.checkMember(ctx, o, &m, order.Created, r.At)
		m.Verified = len(m.Issues) == 0
		r.Verified = r.Verified && m.Verified
		r.Members = append(r.Members, m)
	}
	for i := range r.Members {
		m := &r.Members[i]
		byCluster[m.Cluster] = m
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

func (s orderEvidence) checkMember(ctx context.Context, o *options, m *memberCheck, created, now time.Time) {
	if _, err := netip.ParseAddr(m.Device.Host); err != nil || !m.Device.Evaluated {
		m.Issues = append(m.Issues, "缺少已评估物理成员的管理地址")
		return
	}
	loaded, platform, err := s.observation(ctx, o, m.orderMember)
	if s.journal != nil && s.set == nil && errors.Is(err, errNoOrderObservation) {
		m.checkSnapshot(ctx, s.journal, s.snapshots, created, now)
		return
	}
	if err != nil {
		m.Issues = append(m.Issues, err.Error())
		return
	}
	// A later named journal readback may supersede an older environment
	// observation. An explicitly selected set always supplies the evidence.
	if s.set == nil {
		name, _ := m.snapshotName(s.snapshots)
		for _, snap := range s.snapshots {
			if snap.Device == name && snap.File == "" && snap.CollectedAt.After(loaded.Evidence.CollectedAt) {
				m.checkSnapshot(ctx, s.journal, s.snapshots, created, now)
				return
			}
		}
	}
	m.observe(loaded, platform, s.snapshots, created, now)
}

func (m *memberCheck) observe(loaded workflow.Loaded, platform bootstrap.Platform, snapshots []filestore.Snapshot, created, now time.Time) {
	ev := loaded.Evidence
	m.Snapshot = ev.SnapshotID
	s := filestore.Snapshot{Device: m.Snapshot, Host: cmp.Or(loaded.Host, m.Device.Host), Vendor: platform.Vendor,
		CollectedAt: ev.CollectedAt, File: ev.File, Persistence: ev.Persistence, Fingerprint: loaded.Firewall.Fingerprint(),
		Firewall: loaded.Firewall, ServiceBook: platform.ServiceOverrides}
	m.checkObservation(s, snapshots, created, now)
}
