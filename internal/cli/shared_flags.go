package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// Register the flag definitions once. Each operation receives the flags for
// the sources it can read and the destinations it can write.
func (o *options) registerSharedFlags(root *cobra.Command) {
	f := root.Flags()
	o.read.Bind(root)
	f.StringVar(&o.envFile, "env-file", "", "联机读取时使用的凭据文件（dotenv）")
	f.StringVar(&o.settings, "settings", "", "读取指定的工具设置文件（YAML）")
	f.BoolVar(&o.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	f.StringVar(&o.vendor, "vendor", "", "源设备厂商，可选 hillstone 或 paloalto")
	f.StringVar(&o.file, "config", "", "本地运行配置备份，按文件内容识别厂商")
	f.StringVar(&o.inventoryFile, "inventory", "", "设备清单（YAML），记录物理成员、HA 集群及各安全区域保护的网段")
	f.StringVar(&o.backupDir, "backup-dir", "", "设备配置备份目录，文件名为 <设备名>-<管理IP>.txt，可配合 --inventory 定位转发路径")
	f.StringVar(&o.snapshot, "snapshot-name", "", "读取具名配置快照，可用 firemon snapshot list 查看名称")
	f.StringVar(&o.store, "snapshot-store", "", "保存配置快照与成员规则计数的本地目录")
	f.StringVar(&o.book, "predefined-service", "", "分析时采用的预定义服务映射（JSON），覆盖同名内置项")
	f.StringVar(&o.timezone, "timezone", "", "解释设备时间计划的 IANA 时区，例如 Asia/Shanghai")
	f.StringVar(&o.format, "format", "text", "报告格式，可选 text 或 json")
	f.BoolVar(&o.json, "json", false, "--format json 的简写")
	o.device.register(root)
}

const (
	storeFlags        = "snapshot-store"
	analysisFlags     = "vendor timezone predefined-service"
	connectionFlags   = "host ssh-user port known-hosts command-timeout env-file"
	environmentFlags  = "environment select live offline"
	singleSourceFlags = "config snapshot-name " + storeFlags + " " + analysisFlags + " " + connectionFlags
	fleetSourceFlags  = singleSourceFlags + " inventory backup-dir"
)

// sourceFlags lists the applicable shared flags; workflow-specific flags are
// registered by the command itself. Groups may also have a runnable default.
func sourceFlags(path string) string {
	switch path {
	case "search", "nat", "usage":
		return fleetSourceFlags + " " + environmentFlags
	case "block", "converge", "converge plan":
		return fleetSourceFlags
	case "health":
		return "config snapshot-name inventory backup-dir host " + storeFlags + " " + analysisFlags
	case "parse", "audit":
		return singleSourceFlags + " " + environmentFlags
	case "migrate":
		return singleSourceFlags
	case "cache import", "cache status":
		return "environment select host vendor"
	case "collect", "hits collect":
		return analysisFlags + " " + connectionFlags + " " + storeFlags + " " + environmentFlags
	case "deploy":
		return analysisFlags + " " + connectionFlags + " " + storeFlags
	case "snapshot import":
		return "config host " + storeFlags + " " + analysisFlags
	case "snapshot list", "hits show", "hits import":
		return storeFlags
	case "zones suggest":
		return "inventory backup-dir " + storeFlags + " timezone predefined-service"
	case "predefined-service":
		return "vendor config snapshot-name " + storeFlags + " predefined-service timezone"
	default:
		return ""
	}
}

func shareCommandFlags(root *cobra.Command) {
	var visit func(*cobra.Command)
	visit = func(cmd *cobra.Command) {
		if cmd.Runnable() {
			path := strings.TrimPrefix(cmd.CommandPath(), root.Name()+" ")
			names := "settings no-settings"
			if path != "settings" {
				names += " format"
				if !strings.HasPrefix(path, "settings ") {
					names += " json " + sourceFlags(path)
				}
			}
			for name := range strings.FieldsSeq(names) {
				if cmd.Flags().Lookup(name) == nil {
					cmd.Flags().AddFlag(root.Flags().Lookup(name))
				}
			}
		}
		for _, sub := range cmd.Commands() {
			visit(sub)
		}
	}
	for _, sub := range root.Commands() {
		visit(sub)
	}
}

func (o *options) prepareCommand(cmd *cobra.Command, _ []string) error {
	if cmd.Name() == "help" || cmd.Name() == "completion" || cmd.HasSubCommands() && cmd.Name() != "converge" {
		return nil
	}
	if err := o.resolveFormat(cmd); err != nil {
		return err
	}
	if err := o.validateDeviceFlags(cmd); err != nil {
		return err
	}
	return o.resolveDefaults(cmd)
}

func (o *options) resolveFormat(cmd *cobra.Command) error {
	jsonFlag := cmd.Flags().Lookup("json")
	if jsonFlag != nil && jsonFlag.Changed && jsonFlag.Value.String() == "true" {
		if cmd.Flags().Changed("format") && o.format != formatJSON {
			return &usageError{fmt.Errorf("--json 与 --format %s 冲突，请选择一种报告格式", o.format)}
		}
		o.format = formatJSON
	}
	switch o.format {
	case formatText, formatJSON:
	case formatMarkdown:
		if cmd.Name() != "search" && cmd.Name() != "health" {
			return &usageError{fmt.Errorf("%s 支持 --format text 或 --format json", cmd.CommandPath())}
		}
	default:
		return &usageError{fmt.Errorf("未知报告格式 %q，请用 %s --help 查看 --format 的可选值", o.format, cmd.CommandPath())}
	}
	o.json = o.format == formatJSON
	return nil
}
