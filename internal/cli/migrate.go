package cli

import (
	"context"
	"errors"
	"fmt"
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
		Short: "将源设备配置翻译为目标厂商命令，并标出需要复核的差异",
		Long: "迁移前先用 --init-mapping 生成映射模板，核对两端的安全区域、接口、虚拟路由器、服务和应用。\n" +
			"用 --mapping 翻译对象、路由、访问控制策略和 NAT，再按目标厂商语法在本地重新解析命令。\n" +
			"根据翻译差异复核禁用的拒绝策略和 NAT。退出码 4 表示存在需人工复核的迁移风险。",
		Example: "  firemon migrate --environment lab --select id=edge-a --offline --to paloalto --init-mapping mapping.yaml\n" +
			"  firemon migrate --environment lab --select id=edge-a --offline --to paloalto --mapping mapping.yaml --out draft",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.initMapping != "" && (f.mapping != "" || f.out != "") {
				return &usageError{errors.New("--init-mapping 仅生成映射模板。填写后另行运行 migrate --mapping 文件 --out 目录")}
			}
			return o.migrate(cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.to, "to", "", "目标设备厂商，hillstone 或 paloalto")
	fl.StringVar(&f.mapping, "mapping", "", "已核对的源端到目标端名称映射（YAML）")
	fl.StringVar(&f.initMapping, "init-mapping", "", "写入新的 YAML 映射模板并结束")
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
	if src.Vendor == to {
		return &usageError{fmt.Errorf("源配置和 --to 都是 %s，请指定另一目标厂商", to)}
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
		return writeSkeleton(cmd, o.json, loaded.Config, target, f.initMapping)
	}
	var m migrate.Mapping
	if f.mapping != "" {
		if m, err = yamlfile.LoadMapping(f.mapping); err != nil {
			return &usageError{err}
		}
	}
	res, err := migrate.TranslateContext(cmd.Context(), loaded.Firewall, m, target)
	if errors.Is(err, migrate.ErrZoneMapping) {
		return &usageError{fmt.Errorf("安全区域映射改变了区内或跨区的默认动作，请修正 --mapping 中的 zones：%w", err)}
	}
	if err != nil {
		return err
	}
	return o.outputMigration(cmd, f, src.Vendor, to, res)
}

func (o *options) outputMigration(cmd *cobra.Command, f migrateFlags, from, to firemon.Vendor, res migrate.Result) error {
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	if f.out != "" {
		var report strings.Builder
		printMigration(&printer{w: &report}, from, to, res, true)
		if err := writeMigration(cmd.Context(), f.out, res.Script.Commands, report.String()); err != nil {
			return err
		}
	}
	if o.json {
		if err := writeJSON(cmd, struct {
			From           firemon.Vendor `json:"from"`
			To             firemon.Vendor `json:"to"`
			DisabledDenies []string       `json:"disabled_denies,omitempty"`
			DisabledNATs   []string       `json:"disabled_nats,omitempty"`
			NeedsReview    bool           `json:"needs_review"`
			Items          []migrate.Item `json:"items"`
			Commands       []string       `json:"commands"`
			Readback       string         `json:"readback_fingerprint,omitempty"`
			ReadbackIssue  string         `json:"readback_issue,omitempty"`
		}{from, to, res.DisabledDenies, res.DisabledNATs, res.NeedsReview(), res.Items, res.Script.Commands, res.ReadbackFingerprint, res.ReadbackIssue}); err != nil {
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

// migrationStatus requests operator review for lost denies, disabled NATs
// or target commands that did not read back as planned.
func migrationStatus(res migrate.Result) error {
	if res.NeedsReview() {
		return errUndecided
	}
	return nil
}

func writeSkeleton(cmd *cobra.Command, asJSON bool, src *firemon.Config, target migrate.Target, path string) error {
	m, err := migrate.Skeleton(src, target)
	if err != nil {
		return err
	}
	fh, err := os.CreateTemp(filepath.Dir(path), ".firemon-mapping-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(fh.Name()) }()
	if err := errors.Join(yamlfile.WriteMapping(fh, m), fh.Close()); err != nil {
		return err
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	// Publish the completed template only if the operator's path is still free.
	if err := os.Link(fh.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return &usageError{fmt.Errorf("映射模板 %s 已存在，请用 --mapping 读取，或为 --init-mapping 指定新路径", path)}
		}
		return err
	}
	if asJSON {
		return writeJSON(cmd, map[string]string{"mapping_file": path})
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
		p.f("结论：目标命令已在本地重新解析，可审阅迁移草案。\n")
	}
	p.f("完全等价 %d 项，近似 %d 项，无法翻译 %d 项\n",
		res.Count(migrate.FidelityExact), res.Count(migrate.FidelityApproximate), res.Count(migrate.FidelityUntranslatable))
	printDisabled(p, "禁用的拒绝策略", res.DisabledDenies)
	if len(res.DisabledNATs) > 0 {
		printDisabled(p, "需人工恢复的 NAT", res.DisabledNATs)
	}
	if res.ReadbackFingerprint != "" {
		p.f("生成命令的本地解析指纹 %s\n", res.ReadbackFingerprint)
	}
	if res.ReadbackIssue != "" {
		p.f("生成命令的本地解析结果需复核：%s\n", zhReason(res.ReadbackIssue))
	}

	if !detail {
		var affected []string
		for _, it := range res.Items {
			if it.Kind == migrate.ItemKindRule && it.Fidelity != migrate.FidelityExact {
				affected = append(affected, it.Source+" → "+orDash(strings.Join(it.Target, "、")))
			}
		}
		if len(affected) > 0 {
			p.f("翻译有差异的安全策略（源 → 目标）：%s\n", strings.Join(affected, "；"))
		}
		p.f("用 -v 查看每项差异及原因，-vv 查看完整命令，或用 --out 保存报告和命令。\n")
		return
	}

	if len(res.DisabledDenies) > 0 {
		p.f("请核对禁用拒绝策略后的首条匹配动作，并用 --mapping 补充缺失的应用或服务映射。\n")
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

func printDisabled(p *printer, label string, ids []string) {
	p.f("%s：%d 条", label, len(ids))
	if len(ids) > 0 {
		p.f("（%s）", strings.Join(ids, "、"))
	}
	p.f("\n")
}
