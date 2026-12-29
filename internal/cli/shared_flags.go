package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	ncli "github.com/gatework/netops/v2/cli"
)

// bindOperationFlags exposes evidence and report choices at their consuming command.
func (o *options) bindOperationFlags(root *cobra.Command) {
	f := pflag.NewFlagSet("sources", pflag.ContinueOnError)
	f.StringVar(&o.snapshotID, "snapshot", "", "设备环境中的固定配置快照 ID")
	f.StringVar(&o.file, "device-config", "", "单台设备导出的运行配置`文件`，可直接离线核查")
	f.StringVar(&o.vendor, "vendor", "", "设备`厂商`，可选 hillstone 或 paloalto")
	f.StringVar(&o.inventoryFile, "topology", "", "记录防火墙 HA 集群与安全区域归属的 YAML `文件`")
	f.StringVar(&o.book, "predefined-service", "", "设备上实际的预定义服务表 JSON `文件`，覆盖厂商默认值（见 config --services）")
	f.StringVar(&o.timezone, "timezone", "", "时间计划采用的 IANA `时区`名称（默认依次取 $FIREMON_TIMEZONE、配置文件和设备声明，未知时按 UTC 解析并标记待核实）")
	bind := func(c *cobra.Command, names ...string) {
		for _, name := range names {
			c.PersistentFlags().AddFlag(f.Lookup(name))
		}
	}
	for _, c := range root.Commands() {
		o.bindSources(c, bind)
		switch c.Name() {
		case "hits", "converge":
			c.PersistentFlags().StringVar(&o.hitsDirectory, "hits-dir", "", "旧版参数，改用 --environment 选择计数归档所属环境")
		case "search", "health":
			c.Flags().StringVar(&o.format, "format", "text", "报告格式（text、markdown、json）")
			ncli.SetChoices(c.Flags().Lookup("format"), formatText, formatMarkdown, formatJSON)
			if c.Name() == "search" {
				ncli.SetFlagContract(c.Flags().Lookup("explain"), ncli.FlagContract{
					Effect:    "offline_read",
					Requires:  []string{"src", "dst", "service"},
					Exclusive: []string{"live", "file", "resolve", "plan-out", "cloud-target", "cloud-snapshot"},
				})
			}
		}
	}
}

func (o *options) bindSources(c *cobra.Command, bind func(*cobra.Command, ...string)) {
	switch c.CommandPath() {
	case "firemon parse", "firemon objects", "firemon audit", "firemon migrate", "firemon predefined-service",
		"firemon search", "firemon block", "firemon nat", "firemon health", "firemon usage", "firemon converge":
		o.read.BindPersistent(c)
		bind(c, "device-config", "snapshot", "vendor", "timezone", "predefined-service")
		o.device.register(c)
	case "firemon cache", "firemon snapshot":
		bind(c, "vendor")
		c.PersistentFlags().StringVar(&o.device.host, "host", "", "按设备管理地址筛选")
	case "firemon collect", "firemon hits collect":
		bind(c, "vendor", "timezone", "predefined-service")
	case "firemon hits import", "firemon zones suggest":
		o.read.Bind(c)
		bind(c, "snapshot", "vendor", "timezone", "predefined-service")
	case "firemon change":
		bind(c, "snapshot", "vendor", "timezone", "predefined-service")
	case "firemon order verify":
		bind(c, "snapshot", "timezone", "predefined-service")
	}
	switch c.CommandPath() {
	case "firemon collect", "firemon objects", "firemon search", "firemon block", "firemon converge", "firemon nat", "firemon health", "firemon usage", "firemon zones suggest":
		bind(c, "topology")
	case "firemon hits collect":
		o.read.Bind(c)
		o.device.register(c)
	case "firemon change":
		o.device.register(c)
	}
	for _, sub := range c.Commands() {
		o.bindSources(sub, bind)
	}
}

func (o *options) resolveFormat(cmd *cobra.Command) error {
	format, _ := cmd.Flags().GetString("format")
	if format == "" {
		format = formatText
	}
	o.format = format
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
