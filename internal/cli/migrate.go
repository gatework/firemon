package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/store/disk"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/migrate"
)

type migrateFlags struct {
	to, mapping, initMapping, out string
	verbosity                     int
}

func newMigrateCmd(o *options) *cobra.Command {
	var f migrateFlags
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "策略迁移：把一个厂商的配置翻译成另一个厂商的完整配置与翻译报告",
		Long: "把配置（--config、--snapshot-name 或设备）翻译成目标厂商 --to 的命令：网络、对象、时间计划、按顺序的策略和 NAT。\n" +
			"--mapping 指定目标上的区域、接口、虚拟路由器、预定义服务和应用名称；--init-mapping 生成待填写的骨架。\n" +
			"默认显示迁移结论、翻译质量与回读结果。-v 展开逐项差异，-vv 同时列出完整命令。\n" +
			"无法翻译的策略以禁用状态带过去。用 --out 保存命令与详细报告，离线复核。",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.migrate(cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.to, "to", "", "目标厂商：hillstone 或 paloalto")
	fl.StringVar(&f.mapping, "mapping", "", "映射文件（YAML）")
	fl.StringVar(&f.initMapping, "init-mapping", "", "根据源配置生成映射文件骨架到该路径，然后退出")
	fl.CountVarP(&f.verbosity, "verbose", "v", "展开逐项差异；-vv 同时列出完整命令")
	fl.StringVar(&f.out, "out", "", "保存完整 commands.txt 与详细 report.txt 的目录")
	return cmd
}

func (o *options) migrate(cmd *cobra.Command, f migrateFlags) error {
	to, err := vendor("--to", f.to)
	if err != nil {
		return err
	}
	loaded, src, err := o.load(cmd.Context())
	if err != nil {
		return err
	}
	dst, err := bootstrap.Lookup(to, loaded.Config.Location, nil)
	if err != nil {
		return &usageError{err}
	}
	target, err := bootstrap.MigrationTarget(dst)
	if err != nil {
		return err
	}
	if f.initMapping != "" {
		return writeSkeleton(cmd, loaded.Config, target, f.initMapping)
	}
	var m migrate.Mapping
	if f.mapping != "" {
		if m, err = yamlfile.LoadMapping(f.mapping); err != nil {
			return &usageError{err}
		}
	}
	res, err := migrate.Translate(loaded.Config, m, target)
	if errors.Is(err, migrate.ErrSameVendor) || errors.Is(err, migrate.ErrZoneMapping) {
		return &usageError{err}
	}
	if err != nil {
		return err
	}
	return o.outputMigration(cmd, f, src.Vendor, to, res)
}

func (o *options) outputMigration(cmd *cobra.Command, f migrateFlags, from, to firemon.Vendor, res migrate.Result) error {
	if f.out != "" {
		var report strings.Builder
		printMigration(&printer{w: &report}, from, to, res, true)
		if err := writeMigration(cmd.Context(), f.out, res.Script.Commands, report.String()); err != nil {
			return err
		}
	}
	if o.json {
		if err := writeJSON(cmd.OutOrStdout(), struct {
			From           firemon.Vendor `json:"from"`
			To             firemon.Vendor `json:"to"`
			DisabledDenies []string       `json:"disabled_denies,omitempty"`
			Items          []migrate.Item `json:"items"`
			Commands       []string       `json:"commands"`
			Readback       string         `json:"readback_fingerprint,omitempty"`
			ReadbackIssue  string         `json:"readback_issue,omitempty"`
		}{from, to, res.DisabledDenies, res.Items, res.Script.Commands, res.ReadbackFingerprint, res.ReadbackIssue}); err != nil {
			return err
		}
		return migrationStatus(res)
	}
	p := &printer{w: cmd.OutOrStdout()}
	printMigration(p, from, to, res, f.verbosity > 0)
	if f.verbosity >= 2 {
		p.f("\n命令：\n%s", commandText(res.Script.Commands))
	}
	if f.out != "" {
		p.f("\n命令与报告已写入 %s\n", f.out)
	}
	if p.err != nil {
		return p.err
	}
	return migrationStatus(res)
}

func writeMigration(ctx context.Context, dir string, commands []string, report string) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := disk.Lock(ctx, filepath.Join(dir, ".firemon-migration.lock"), 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	return publishScript(ctx, scriptFile{filepath.Join(dir, "commands.txt"), commandText(commands)},
		scriptFile{filepath.Join(dir, "report.txt"), report})
}

// migrationStatus requests operator review when a deny was lost or the
// target commands did not read back as planned.
func migrationStatus(res migrate.Result) error {
	if len(res.DisabledDenies) > 0 || res.ReadbackIssue != "" {
		return errUndecided
	}
	return nil
}

func writeSkeleton(cmd *cobra.Command, src *firemon.Config, target migrate.Target, path string) error {
	m, err := migrate.Skeleton(src, target)
	if err != nil {
		return err
	}
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := yamlfile.WriteMapping(fh, m); err != nil {
		_ = fh.Close()
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("映射文件骨架已写入 %s：请填写接口对应的目标端口，并核对服务与应用的对应关系\n", path)
	return p.err
}

func printMigration(p *printer, from, to firemon.Vendor, res migrate.Result, detail bool) {
	p.f("策略迁移报告：%s → %s\n", from, to)
	if migrationStatus(res) != nil {
		p.f("结论：需人工复核，修正下列问题后再安排下发。\n")
	} else {
		p.f("结论：目标命令已回读，可审阅迁移草案。\n")
	}
	p.f("完全等价 %d 项，近似 %d 项，无法翻译 %d 项\n",
		res.Count(migrate.FidelityExact), res.Count(migrate.FidelityApproximate), res.Count(migrate.FidelityUntranslatable))
	p.f("禁用的拒绝策略：%d 条\n", len(res.DisabledDenies))
	if res.ReadbackFingerprint != "" {
		p.f("目标命令回读指纹 %s\n", res.ReadbackFingerprint)
	}
	if res.ReadbackIssue != "" {
		p.f("目标命令回读需要复核：%s\n", zhReason(res.ReadbackIssue))
	}
	if !detail {
		p.f("用 -v 查看逐项差异，-vv 查看完整命令，或用 --out 目录保存两份文件。\n")
		return
	}
	if len(res.DisabledDenies) > 0 {
		p.f("⚠ 拒绝策略 %s 无法翻译，已以禁用状态迁移：目标设备上它们拦截的流量将不再被拦截，修正前不要下发（可用 --mapping 补充应用或服务对应）\n",
			strings.Join(res.DisabledDenies, "、"))
	}
	for _, fid := range []migrate.Fidelity{migrate.FidelityUntranslatable, migrate.FidelityApproximate} {
		first := true
		for _, it := range res.Items {
			if it.Fidelity != fid {
				continue
			}
			if first {
				p.f("\n■ %s\n", text(fidelityText, fid, fid.String()))
				first = false
			}
			p.f("  %s %s → %s：%s\n", text(itemKindText, it.Kind, it.Kind.String()), it.Source, orDash(strings.Join(it.Target, ",")), orDash(zhReason(it.Reason)))
		}
	}
}
