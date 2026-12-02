package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

func newCollectCmd(o *options) *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:     "collect --name 快照名",
		Short:   "归档指定物理成员的运行配置",
		Long:    "用 --host 和 --vendor 直连设备，或用 --environment 和 --select 选择清单中的设备。保存厂商、管理地址、采集时间和配置指纹。后续策略查询、健康评估和收敛审查可用 --snapshot-name 引用此次归档的设备。",
		Example: "  firemon collect --host 192.0.2.10 --vendor hillstone --name edge-a\n  firemon collect --environment lab --select site=dc1 --name edge-a",
		Args:    snapshotArgs(&name),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.profile == nil && (o.device.host == "" || o.vendor == "") {
				return &usageError{errors.New("直连采集需要 --host 和 --vendor，或用 --environment 选择设备清单")}
			}
			return o.saveSnapshot(cmd, name)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "归档使用的物理成员名称")
	return cmd
}

func newSnapshotCmd(o *options) *cobra.Command {
	parent := &cobra.Command{Use: "snapshot", Short: "导入配置备份，查看本地配置快照清单"}
	var name string
	imp := &cobra.Command{
		Use:     "import --config 备份文件 --name 快照名",
		Short:   "从本地配置备份创建具名快照",
		Long:    "解析已有备份并记录文件来源和导入时间。可用 --host 登记该物理成员的管理地址，供后续核对设备身份。",
		Example: "  firemon snapshot import --config edge.conf --name edge-a --host 192.0.2.10",
		Args:    snapshotArgs(&name, "config"),
		RunE:    func(cmd *cobra.Command, _ []string) error { return o.saveSnapshot(cmd, name) },
	}
	imp.Flags().StringVar(&name, "name", "", "配置所属的物理成员名称")
	list := &cobra.Command{
		Use: "list", Short: "列出已保存的快照及设备、时间和配置指纹",
		Example: "  firemon snapshot list --snapshot-store ./snapshots",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := bootstrap.OpenSnapshots(o.store)
			if err != nil {
				return err
			}
			return o.listSnapshots(cmd, store)
		},
	}
	parent.AddCommand(imp, list)
	return parent
}

// snapshotArgs checks the archive key and required sources before opening files or contacting a member.
func snapshotArgs(name *string, required ...string) cobra.PositionalArgs {
	return usageArgs(func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("请用 --name 指定物理成员的快照名称")
		}
		if err := filestore.ValidateName(*name); err != nil {
			return fmt.Errorf("--name %q 不是有效的快照名称，请填写单个目录名（最长 128 字节）", *name)
		}
		for _, flag := range required {
			if cmd.Flags().Lookup(flag).Value.String() == "" {
				return fmt.Errorf("%s 需要 --%s，请查看 %s --help", cmd.CommandPath(), flag, cmd.CommandPath())
			}
		}
		return nil
	})
}

func (o *options) saveSnapshot(cmd *cobra.Command, name string) error {
	loaded, platform, err := o.load(cmd.Context())
	if err != nil {
		return err
	}
	if o.readErr != nil {
		return &evidenceReadError{o.readErr, o.evidence}
	}
	if o.evidence != nil && o.evidence.Failure != failure.CodeUnset {
		return &evidenceReadError{failure.New(o.evidence.Failure, "配置采集未完整完成"), o.evidence}
	}
	store, err := bootstrap.OpenSnapshots(o.store)
	if err != nil {
		return err
	}
	snap := filestore.Snapshot{Device: name, Host: loaded.Host, File: loaded.Evidence.File,
		CollectedAt: loaded.Evidence.CollectedAt, SavedAt: o.deps.Now().UTC(), Config: loaded.Config, Raw: loaded.Raw, ServiceBook: platform.Services}
	if snap.File != "" {
		snap.ImportedAt = snap.SavedAt
	}
	snap, err = store.Save(cmd.Context(), snap)
	if errors.Is(err, filestore.ErrChanged) {
		return &usageError{fmt.Errorf("快照 %s 已绑定设备，请核对 --host 和厂商，或为其他设备指定新的 --name：%w", name, err)}
	}
	if err != nil {
		return err
	}
	if o.json {
		return o.writeReadResult(cmd, snap)
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("已保存快照 %s（%s，%d 条策略，指纹 %s）到 %s\n", snap.Device, snap.Vendor, len(loaded.Config.Rules), snap.Fingerprint[:16], o.store)
	if snap.File == "" {
		p.f("采集设备 %s，采集时间 %s\n", snap.Host, snap.CollectedAt.Format(time.RFC3339))
	} else {
		p.f("导入文件 %s，本地导入时间 %s\n", snap.File, snap.ImportedAt.Format(time.RFC3339))
	}
	return p.err
}

func (o *options) listSnapshots(cmd *cobra.Command, store *filestore.Store) error {
	snaps, err := store.List(cmd.Context())
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(cmd.OutOrStdout(), snaps)
	}
	rows := make([][]string, 0, len(snaps))
	for _, s := range snaps {
		at := "未知"
		if !s.CollectedAt.IsZero() {
			at = s.CollectedAt.Format(time.RFC3339)
		} else if !s.ImportedAt.IsZero() {
			at = s.ImportedAt.Format(time.RFC3339) + "（导入）"
		} else if !s.SavedAt.IsZero() {
			at = s.SavedAt.Format(time.RFC3339) + "（归档）"
		}
		rows = append(rows, []string{s.Device, s.Vendor.String(), s.Host, at, s.Fingerprint[:16]})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("快照库 %s，共 %d 台设备\n", o.store, len(snaps))
	if len(snaps) > 0 {
		p.table("设备\t厂商\t管理地址\t采集或导入时间\t指纹", rows)
	}
	return p.err
}

// loadSnapshot compiles a stored snapshot; its vendor selects the platform.
func (o *options) loadSnapshot(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	if o.file != "" {
		return workflow.Loaded{}, bootstrap.Platform{}, &usageError{errors.New("--config 和 --snapshot-name 只能二选一")}
	}
	store, err := bootstrap.OpenSnapshots(o.store)
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	snap, err := o.loadStored(ctx, store, o.snapshot)
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, snapshotError(err, o.snapshot, o.store)
	}
	if o.vendor != "" {
		if v, err := firemon.ParseVendor(o.vendor); err != nil || v != snap.Vendor {
			return workflow.Loaded{}, bootstrap.Platform{}, &usageError{errors.New("--vendor 与快照的厂商 " + snap.Vendor.String() + " 不一致")}
		}
	}
	host, err := snapshotHost(snap.Host, o.device.host)
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	requested, err := o.serviceBook()
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	p, err := snapshotPlatform(snap, requested)
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	loaded, err := workflow.FromConfig(snap.Config)
	loaded.Host, loaded.Evidence = host, snapshotEvidence(snap)
	if err == nil && o.read.Offline {
		row := &readEvidence{Device: snap.Device, Source: cache.SourceStored, ModelFingerprint: loaded.Firewall.Fingerprint()}
		row.RecordedAt, row.Cached = snap.CollectedAt, true
		if snap.Raw != "" {
			row.Digest = evidence.DigestString(snap.Raw)
		}
		o.evidence = row
	}
	return loaded, p, err
}

// snapshotHost binds an unaddressed file import or checks the recorded
// device. Equivalent IP spellings and DNS host-name case are immaterial.
func snapshotHost(recorded, requested string) (string, error) {
	host, err := filestore.BindHost(recorded, requested)
	if err != nil {
		return "", &usageError{fmt.Errorf("指定的设备地址 %q 与快照中的 %q 不一致", requested, recorded)}
	}
	return host, nil
}

func snapshotEvidence(s filestore.Snapshot) inventory.Evidence {
	return inventory.Evidence{Source: "snapshot", Snapshot: s.Device, File: s.File,
		CollectedAt: s.CollectedAt, ImportedAt: s.ImportedAt, Fingerprint: s.Fingerprint}
}

// defaultStore is the snapshot store, ~/.local/share/gatework/firemon/snapshots.
func defaultStore(getenv func(string) string) string {
	return dataDir(getenv, "snapshots", "firemon-snapshots")
}

// loadStored loads a snapshot; one stored by another firemon version is
// reparsed from its original text in memory. The stored evidence stays intact.
func (o *options) loadStored(ctx context.Context, store *filestore.Store, name string) (filestore.Snapshot, error) {
	snap, err := store.Load(ctx, name)
	stale := errors.Is(err, filestore.ErrStale)
	if err != nil && !stale {
		return snap, err
	}
	zone := snap.TimeZone
	if snap.Config != nil {
		zone = cmp.Or(snap.Config.TimeZone, zone)
	}
	if o.timezoneExplicit && zone != "" && zone != o.timezone {
		return filestore.Snapshot{}, &usageError{fmt.Errorf("--timezone %s 与快照 %s 记录的时区 %s 不符", o.timezone, name, zone)}
	}
	if !stale {
		return snap, nil
	}
	if snap.Raw == "" {
		return filestore.Snapshot{}, fmt.Errorf("%w: 快照 %s 缺少原始配置，无法重新解析", filestore.ErrCorrupt, name)
	}
	loc, err := time.LoadLocation(cmp.Or(snap.TimeZone, o.timezone, "Local"))
	if err != nil {
		return filestore.Snapshot{}, &usageError{err}
	}
	p, err := bootstrap.Lookup(snap.Vendor, loc, snap.ServiceBook)
	if err != nil {
		return filestore.Snapshot{}, err
	}
	cfg, err := p.ParseContext(ctx, snap.Raw)
	if err != nil {
		return filestore.Snapshot{}, fmt.Errorf("重新解析快照 %s：%w", name, err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		return filestore.Snapshot{}, err
	}
	snap.Config, snap.Fingerprint, snap.ServiceBook = cfg, fw.Fingerprint(), p.Services
	fmt.Fprintf(o.deps.Stderr, "提示：快照 %s 由旧版本保存，本次已从原始配置重新解析\n", name)
	return snap, nil
}
