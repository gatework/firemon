package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/migrate"
)

type migrateFlags struct {
	to, mapping, template, out string
	verbosity                  int
}

func newMigrateCmd(o *options) *cobra.Command {
	var f migrateFlags
	cmd := &cobra.Command{
		Use:   "migrate --to 目标厂商 [--mapping 映射文件] [--output 输出目录]",
		Short: "将源设备配置翻译为目标厂商命令，并标出需要复核的差异",
		Long: "迁移前先用 --template 生成映射模板，核对两端的安全区域、接口、虚拟路由器、服务和应用。\n" +
			"用 --mapping 翻译对象、路由、访问控制策略和 NAT。按空目标设备生成迁移草案，在本地重新解析目标厂商命令。\n" +
			"复核策略、默认动作、转发、NAT 和主备等运行差异。退出码 4 表示迁移草案仍需人工复核。",
		Example: "  firemon migrate --device-config edge.conf --to paloalto --template mapping.yaml\n" +
			"  firemon migrate --environment lab --select id=edge-a --offline --to paloalto --mapping mapping.yaml --output draft",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.template != "" && (f.mapping != "" || f.out != "") {
				return &usageError{errors.New("--template 仅生成映射模板。填写后另行运行 migrate --mapping 文件 --output 目录")}
			}
			return o.migrate(cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.SetNormalizeFunc(migrateFlagName)
	fl.StringVar(&f.to, "to", "", "目标设备厂商，hillstone 或 paloalto")
	fl.StringVar(&f.mapping, "mapping", "", "已核对的源端到目标端名称映射（YAML）")
	fl.StringVar(&f.template, "template", "", "写入新的 YAML 映射模板并结束")
	fl.CountVarP(&f.verbosity, "verbose", "v", "展开逐项差异；-vv 同时列出完整命令")
	fl.StringVarP(&f.out, "output", "o", "", "保存完整 commands.txt 与详细 report.txt 的目录")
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
	if f.template != "" {
		return writeSkeleton(cmd, o.json, loaded.Config, target, f.template)
	}
	var m migrate.Mapping
	if f.mapping != "" {
		if m, err = yamlfile.LoadMapping(cmd.Context(), f.mapping); err != nil {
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
	source := inventory.Device{
		Name: cmp.Or(loaded.Config.Hostname, loaded.Evidence.Snapshot, "未命名设备"), Host: loaded.Host,
		Evaluated: true, HA: loaded.Config.HAEnabled, Evidence: loaded.Evidence,
	}
	return o.outputMigration(cmd, f, source, src.Vendor, to, res)
}

func (o *options) outputMigration(cmd *cobra.Command, f migrateFlags, source inventory.Device, from, to firemon.Vendor, res migrate.Result) error {
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	if f.out != "" {
		var report strings.Builder
		printMigration(&printer{w: &report}, source, from, to, res, true)
		if err := writeMigration(cmd.Context(), f.out, res.Script.Commands, report.String()); err != nil {
			return err
		}
	}
	if o.json {
		if err := o.writeReadResult(cmd, struct {
			SourceDevice   inventory.Device      `json:"source_device"`
			From           firemon.Vendor        `json:"from"`
			To             firemon.Vendor        `json:"to"`
			DisabledDenies []string              `json:"disabled_denies,omitempty"`
			DisabledNATs   []string              `json:"disabled_nats,omitempty"`
			NeedsReview    bool                  `json:"needs_review"`
			ReviewIssues   []migrate.ReviewIssue `json:"review_issues,omitempty"`
			Items          []migrate.Item        `json:"items"`
			Commands       []string              `json:"commands"`
			Readback       string                `json:"readback_fingerprint,omitempty"`
			ReadbackIssue  string                `json:"readback_issue,omitempty"`
		}{
			SourceDevice: source, From: from, To: to,
			DisabledDenies: res.DisabledDenies, DisabledNATs: res.DisabledNATs,
			NeedsReview: res.NeedsReview(), ReviewIssues: res.ReviewIssues,
			Items: res.Items, Commands: res.Script.Commands,
			Readback: res.ReadbackFingerprint, ReadbackIssue: res.ReadbackIssue,
		}); err != nil {
			return err
		}
		return migrationStatus(res)
	}
	p := &printer{w: cmd.OutOrStdout()}
	printMigration(p, source, from, to, res, f.verbosity > 0)
	if f.verbosity >= 2 {
		p.f("\n命令：\n%s", commandText(res.Script.Commands))
	}
	if f.out != "" {
		p.f("\n迁移草案 %s\n差异报告 %s\n", filepath.Join(f.out, "commands.txt"), filepath.Join(f.out, "report.txt"))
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

// migrationStatus preserves the generated draft when cutover needs review.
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
			return &usageError{fmt.Errorf("映射模板 %s 已存在，请用 --mapping 读取，或为 --template 指定新路径", path)}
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

func printMigration(p *printer, source inventory.Device, from, to firemon.Vendor, res migrate.Result, detail bool) {
	p.f("源设备 %s（%s） → 目标厂商 %s（从空配置生成迁移草案）\n", source.Label(), from, to)
	if migrationStatus(res) != nil {
		p.f("结论：需人工复核，修正下列问题后再安排下发。\n")
	} else {
		p.f("结论：目标命令已在本地重新解析，可审阅迁移草案。\n")
	}
	p.f("完全等价 %d 项，近似 %d 项，无法翻译 %d 项\n",
		res.Count(migrate.FidelityExact), res.Count(migrate.FidelityApproximate), res.Count(migrate.FidelityUntranslatable))
	printMigrationRules(p, "禁用的拒绝策略", res.DisabledDenies, detail)
	printMigrationRules(p, "需人工恢复的 NAT", res.DisabledNATs, detail)
	if detail {
		p.f("源配置依据：%s\n", configurationEvidence(source.Evidence))
		if res.ReadbackFingerprint != "" {
			p.f("迁移草案本地解析指纹 %s\n", res.ReadbackFingerprint)
		}
	}
	if res.ReadbackIssue != "" {
		p.f("生成命令的本地解析结果需复核：%s\n", zhReason(res.ReadbackIssue))
	}

	if !detail {
		printMigrationSummary(p, res)
		return
	}
	for _, issue := range res.ReviewIssues {
		p.f("需复核 %s %s：%s\n", text(itemKindText, issue.Kind, issue.Kind.String()), orDash(issue.Source), zhReason(issue.Reason))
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

func printMigrationSummary(p *printer, res migrate.Result) {
	var review []string
	for _, issue := range res.ReviewIssues {
		if issue.Source != "" {
			review = append(review, text(itemKindText, issue.Kind, issue.Kind.String())+" "+issue.Source)
		}
	}
	if len(review) > 0 {
		printMigrationRules(p, "需复核的配置项", review, false)
	}
	var affected []string
	for _, it := range res.Items {
		if it.Kind == migrate.ItemKindRule && it.Fidelity != migrate.FidelityExact {
			affected = append(affected, it.Source+" → "+orDash(strings.Join(it.Target, "、")))
		}
	}
	if len(affected) > 0 {
		printMigrationRules(p, "翻译有差异的安全策略（源 → 目标）", affected, false)
	}
	p.f("用 -v 查看每项差异及原因，-vv 查看完整命令，或用 --output 保存报告和命令。\n")
}

func printMigrationRules(p *printer, label string, rules []string, detail bool) {
	p.f("%s：%d 条", label, len(rules))
	if !detail && len(rules) > 4 {
		p.f("（%s，另有 %d 条）", strings.Join(rules[:4], "、"), len(rules)-4)
	} else if len(rules) > 0 {
		p.f("（%s）", strings.Join(rules, "、"))
	}
	p.f("\n")
}
