package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

func newCollectCmd(o *options) *cobra.Command {
	var name string
	var list bool
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "保存设备配置为快照，或列出已保存的快照",
		Long: "读取运行配置（或 --config 指定的文件），解析后以 --name 为名保存到快照目录 --snapshot-store；\n" +
			"其他命令用 --snapshot-name 名称 使用该快照。--list 列出已保存的快照。",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := bootstrap.OpenSnapshots(o.store)
			if err != nil {
				return err
			}
			if list {
				return o.listSnapshots(cmd, store)
			}
			return o.saveSnapshot(cmd, store, name)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "快照名称，通常用设备名")
	cmd.Flags().BoolVar(&list, "list", false, "列出已保存的快照")
	o.read.Bind(cmd)
	return cmd
}

func newSnapshotCmd(o *options) *cobra.Command {
	parent := &cobra.Command{Use: "snapshot", Short: "管理配置快照"}
	var name string
	imp := &cobra.Command{Use: "import [FILE]", Short: "从本地配置文件导入具名快照", Args: usageArgs(cobra.MaximumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if cmd.Flags().Changed("config") {
					return &usageError{errors.New("请仅指定一个设备配置文件")}
				}
				o.file = args[0]
			}
			if o.file == "" || name == "" || o.snapshot != "" {
				return &usageError{errors.New("导入需要 --config FILE 和 --name，不接受 --snapshot-name")}
			}
			store, err := bootstrap.OpenSnapshots(o.store)
			if err != nil {
				return err
			}
			return o.saveSnapshot(cmd, store, name)
		}}
	imp.Flags().StringVar(&name, "name", "", "快照名称")
	list := &cobra.Command{Use: "list", Short: "列出已保存的快照", Args: usageArgs(cobra.NoArgs), RunE: func(cmd *cobra.Command, _ []string) error {
		store, err := bootstrap.OpenSnapshots(o.store)
		if err != nil {
			return err
		}
		return o.listSnapshots(cmd, store)
	}}
	parent.AddCommand(imp, list)
	return parent
}

func (o *options) saveSnapshot(cmd *cobra.Command, store *filestore.Store, name string) error {
	if name == "" {
		return &usageError{errors.New("需要 --name 指定快照名称")}
	}
	if o.snapshot != "" {
		return &usageError{errors.New("collect 需要配置文件或在线设备，不能从已有快照重新采集")}
	}
	loaded, platform, err := o.load(cmd.Context())
	if err != nil {
		return err
	}
	snap := filestore.Snapshot{Device: name, Host: loaded.Host, File: loaded.Evidence.File,
		CollectedAt: loaded.Evidence.CollectedAt, Config: loaded.Config, Raw: loaded.Raw, ServiceBook: platform.Services}
	if snap.File != "" {
		snap.ImportedAt = o.deps.Now().UTC()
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
	return p.err
}

func (o *options) listSnapshots(cmd *cobra.Command, store *filestore.Store) error {
	snaps, err := store.List(cmd.Context())
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(cmd, snaps)
	}
	rows := make([][]string, 0, len(snaps))
	for _, s := range snaps {
		at := "未知"
		if !s.CollectedAt.IsZero() {
			at = s.CollectedAt.Format(time.RFC3339)
		} else if !s.ImportedAt.IsZero() {
			at = s.ImportedAt.Format(time.RFC3339) + "（导入）"
		}
		rows = append(rows, []string{s.Device, s.Vendor.String(), s.Host, at, s.Fingerprint[:16]})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.table("设备\t厂商\t管理地址\t采集时间\t指纹", rows)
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
	cfg, err := p.Parse(snap.Raw)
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
