package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/config"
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
	"github.com/gatework/firemon/internal/workflow"
)

func newOrderCmd(o *options) *cobra.Command {
	group := &cobra.Command{Use: "order", Short: "复核整张访问工单及参与设备的证据"}
	cmd := &cobra.Command{
		Use: "verify FILE", Short: "按原请求、物理成员回执与本地运行配置复核整单",
		Long:    "读取 search --plan-out 导出的 .order 或 .cloudplan。云工单检查已保存的控制面回读与实际流量证据。逐跳核对访问、NAT、前序依赖以及设备写入、回读和保存或提交回执。可指定变更后采集的配置快照。全部核实返回 0，证据待核实返回 4。\n旧入口 verify --order FILE 已迁至 order verify FILE。可复核模型 13 工单，用 --journal DIR 指定原执行目录。模型 12 工单须从配置原文重新导出并审阅。",
		Example: "  firemon order verify ./plans/ORDER.order --environment lab --snapshot ID --json",
		Args:    usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.HasSuffix(args[0], ".cloudplan") {
				return o.verifyCloudOrder(cmd, args[0])
			}
			return o.verifyOrder(cmd, args[0])
		},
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

func (s orderEvidence) parse(ctx context.Context, o *options, m orderMember, obs archive.Observation) (filestore.Snapshot, error) {
	reader := *o
	reader.device.host, reader.toolDir = m.Device.Host, "" // Verification parses in memory.
	if m.Zone != "" && !reader.timezoneExplicit {
		reader.timezone, reader.timezoneDefault = m.Zone, false
	}
	book := m.Services
	if o.book != "" {
		book = s.book
	}
	p, err := platformFor(m.Vendor, reader.timezone, book)
	if err != nil {
		return filestore.Snapshot{}, err
	}
	loaded, p, err := reader.parseObservation(ctx, p, obs, &readEvidence{})
	if err != nil {
		return filestore.Snapshot{}, err
	}
	return filestore.Snapshot{Host: m.Device.Host, Vendor: p.Vendor, CollectedAt: obs.RecordedAt,
		Environment: m.Source.Environment, Member: m.Source.Member, View: m.Source.View,
		Fingerprint: loaded.Firewall.Fingerprint(), Firewall: loaded.Firewall, ServiceBook: p.ServiceOverrides}, nil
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
	phase, err := publication.checkRead(ctx, archive.Observation{RecordedAt: obs.RecordedAt, Digest: obs.Digest}, nil)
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
	if !m.Device.Evaluated {
		m.Issues = append(m.Issues, "缺少已评估的物理成员")
		return
	}
	if m.Source.Environment != "" {
		current, err := s.boundObservation(ctx, o, m.orderMember)
		if err != nil {
			m.Issues = append(m.Issues, err.Error())
			return
		}
		if current.Firewall != nil {
			if s.set == nil {
				m.Snapshot = current.Device
				m.checkObservation(current, s.snapshots, created, now)
				return
			}
			s.snapshots = append(slices.Clip(s.snapshots), current)
		}
	}
	obs, err := s.config(ctx, m.orderMember)
	if s.journal != nil && s.set == nil && errors.Is(err, errNoOrderObservation) {
		m.checkSnapshot(ctx, s.journal, s.snapshots, created, now)
		return
	}
	if err != nil {
		m.Issues = append(m.Issues, err.Error())
		return
	}
	if s.set == nil {
		name, _ := m.snapshotName(s.snapshots)
		for _, snap := range s.snapshots {
			if snap.Device == name && snap.File == "" && snap.CollectedAt.After(obs.RecordedAt) {
				m.checkSnapshot(ctx, s.journal, s.snapshots, created, now)
				return
			}
		}
	}
	observed, err := s.parse(ctx, o, m.orderMember, obs)
	if err != nil {
		m.Issues = append(m.Issues, err.Error())
		return
	}
	if s.set != nil {
		observed.Device = s.set.ID
	}
	m.Snapshot = observed.Device
	m.checkObservation(observed, s.snapshots, created, now)
}

// A pinned set and a journal readback must still agree with the original
// member's latest publication. A cached file cannot supply a write marker.
func (s orderEvidence) boundObservation(ctx context.Context, o *options, m orderMember) (filestore.Snapshot, error) {
	if selected := o.orderEnvironment(); selected != "" && selected != m.Source.Environment {
		return filestore.Snapshot{}, errors.New("所选环境与工单成员的配置来源不一致")
	}
	target, err := netconnector.Target(m.Vendor, m.Device.Host)
	if err != nil {
		return filestore.Snapshot{}, err
	}
	env, err := o.environmentForSource(ctx, target, m.Vendor, m.Source)
	if err != nil {
		return filestore.Snapshot{}, err
	}
	return s.environmentObservation(ctx, o, env, m)
}

// environmentObservation uses the acquisition marker's time and digest. Import time,
// cached reads and fallback configuration cannot establish a physical observation.
func (s orderEvidence) environmentObservation(ctx context.Context, o *options, env *environmentPublication, m orderMember) (filestore.Snapshot, error) {
	snapshot := filestore.Snapshot{Device: env.name() + "/" + env.member.ID, Environment: env.name(), Member: env.member.ID,
		View: env.member.Labels["view"], Host: env.member.Mgmt.String(), Vendor: m.Vendor}
	marker, err := env.read(ctx)
	if err != nil || marker.At.IsZero() {
		return snapshot, err
	}
	if marker.Digest == "" {
		snapshot.PendingSince = marker.At
		return snapshot, env.pending()
	}
	a, err := archive.OpenExisting(filepath.Join(env.profile.CacheDir, "configurations"))
	if err != nil {
		return snapshot, err
	}
	// A collector may have stored a newer physical read and stopped before
	// publishing its marker. A known newer observation invalidates the old proof.
	head, status, err := a.Status(ctx, env.key)
	if err != nil {
		return snapshot, err
	}
	if head != nil && head.Checked.Equal(marker.At) && head.Version.Digest != marker.Digest {
		return snapshot, env.pending()
	}
	if status != nil && status.Receipt != nil && status.Receipt.Source == cache.SourceCollected {
		for _, dim := range status.Receipt.Dimensions {
			if dim.Dimension == "configuration" && dim.ObservedAt.After(marker.At) {
				return snapshot, env.pending()
			}
		}
	}
	// An import can become the archive head after a physical observation. The
	// marker pins the exact observed bytes, including when a newer file differs.
	raw, err := a.Get(ctx, config.Version{Digest: marker.Digest})
	if err != nil {
		return snapshot, err
	}
	m.Device.Host = snapshot.Host
	parsed, err := s.parse(ctx, o, m, archive.Observation{Text: raw, RecordedAt: marker.At})
	if err != nil {
		return snapshot, err
	}
	snapshot.CollectedAt, snapshot.Persistence, snapshot.WriteReview = marker.At, string(marker.Persistence), string(marker.Review)
	snapshot.Firewall, snapshot.Fingerprint, snapshot.ServiceBook = parsed.Firewall, parsed.Fingerprint, parsed.ServiceBook
	return snapshot, nil
}
