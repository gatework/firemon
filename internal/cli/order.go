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

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	netinv "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func newOrderCmd(o *options) *cobra.Command {
	group := &cobra.Command{Use: "order", Short: "复核整张访问工单及参与设备的证据"}
	var journal string
	verify := &cobra.Command{
		Use: "verify FILE", Short: "按原请求、物理成员回执与本地运行配置复核整单",
		Long:    "读取 search --plan-out 导出的 .order 文件。逐跳重查访问和 NAT，核对已变更设备的写入、回读及保存或提交证据。默认读取本地环境中的已采集配置，也可指定变更后的固定配置快照。全部核实返回 0，证据待复核返回 4。",
		Example: "  firemon order verify ./plans/ORDER.order --environment lab --snapshot ID --json",
		Args:    usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			order, err := readOrder(cmd.Context(), args[0])
			if err != nil {
				return &usageError{err}
			}
			if order.Environment != "" && order.Environment != o.orderEnvironment() {
				return &usageError{errors.New("所选环境与工单来源不一致")}
			}
			r, err := o.checkOrder(cmd.Context(), order, filepath.Dir(args[0]), cmp.Or(journal, filepath.Join(o.toolDir, "deploy")))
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
		},
	}
	verify.Flags().StringVar(&o.snapshotID, "snapshot", "", "变更后用于复核的固定配置快照 ID")
	verify.Flags().StringVar(&journal, "journal", "", "设备变更执行回执所在的私有目录")
	group.AddCommand(verify)
	return group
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

// orderEvidence has no dialer or write handle. Every device uses one explicit
// fixed set or the selected environment's local configuration archive.
type orderEvidence struct {
	set       *snapshot.Set
	archive   *archive.Archive
	inventory *device.Inventory
}

func (o *options) orderEvidence(ctx context.Context) (s orderEvidence, err error) {
	if o.fixedSet != nil {
		s.set = o.fixedSet
		return s, nil
	}
	if o.profile == nil {
		return s, nil
	}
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
	return m.matchesObserved(d) && d.Labels["view"] == m.View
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
	if m.Timezone != "" {
		reader.timezone, reader.timezoneDefault = m.Timezone, false
	}
	platform, err = platformFor(m.Vendor, reader.timezone, m.Services)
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
		if !m.matches(row.Device) {
			return empty, errors.New("固定快照中的物理成员或视图与工单不符")
		}
		if row.TimeBasis != "observation" {
			return empty, errors.New("配置缺少设备观测时间")
		}
		return archive.Observation{Text: raw, RecordedAt: row.ObservedAt, Cached: true}, nil
	}
	if s.archive == nil || s.inventory == nil {
		return empty, errors.New("缺少环境中的设备配置观测")
	}
	d, ok := s.inventory.ByAddr(ip.Unmap())
	if !ok || !m.matches(d) {
		return empty, errors.New("设备清单身份或视图与工单不符")
	}
	obs, err := s.archive.Observe(ctx, d, m.View, cache.ModeOffline, time.Hour, nil)
	if err != nil {
		return empty, err
	}
	// Imports and failed refreshes cannot impersonate a successful collection.
	if obs.Attempt == nil || obs.Attempt.Failed() || obs.Attempt.Receipt == nil || obs.Attempt.Receipt.Source != cache.SourceCollected ||
		!m.matchesObserved(obs.Attempt.Receipt.Device) || !collectedAt(obs.Attempt.Receipt, obs.RecordedAt) {
		return empty, errors.New("缺少与当前配置时间相符的设备采集回执")
	}
	return obs, nil
}

func (m orderMember) matchesObserved(d device.Device) bool {
	// Archive keys already bind the configuration view; collection receipts
	// only contain the stable ID, platform and address.
	return sameMemberHost(d.Mgmt.String(), m.Device.Host) && d.Platform == m.Vendor.PlatformKey() && (m.MemberID == "" || d.ID == m.MemberID)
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
	src, err := o.orderEvidence(ctx)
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
		loaded, platform, err := src.observation(ctx, o, member)
		if err != nil {
			m.Issues = append(m.Issues, err.Error())
		} else {
			m.observe(loaded, platform, order.Created, r.At)
		}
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

func (m *memberCheck) observe(loaded workflow.Loaded, platform bootstrap.Platform, created, now time.Time) {
	m.Snapshot, m.ObservedAt, m.Observed = loaded.Evidence.SnapshotID, loaded.Evidence.CollectedAt, loaded.Firewall.Fingerprint()
	if m.Receipt != nil {
		if m.Receipt.Record.Finished.IsZero() {
			m.Issues = append(m.Issues, "执行回执没有完成时间")
		}
		if m.Receipt.Record.Finished.After(created) {
			created = m.Receipt.Record.Finished
		}
	}
	if m.ObservedAt.IsZero() || m.ObservedAt.Before(created) || m.ObservedAt.After(now) {
		m.Issues = append(m.Issues, "需要工单导出及执行完成后的设备观测")
		return
	}
	m.firewall, m.platform = loaded.Firewall, platform
	if evidence.Digest(m.Observed) != m.Expected {
		m.Issues = append(m.Issues, "成员运行配置指纹与工单预期不符")
	}
}
