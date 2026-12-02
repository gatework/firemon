package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// operatorFlags renders the command's actual flags. Grouping is for reading
// the help; it does not decide what parameters a command accepts.
func operatorFlags(cmd *cobra.Command) string {
	type row struct{ label, usage string }
	var sections [6][]row
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden || cmd == cmd.Root() && f.Name != "version" && f.Name != "help" {
			return
		}
		label := "--" + f.Name
		if f.Shorthand != "" {
			label = "-" + f.Shorthand + ", " + label
		}
		if arg := flagOperand(cmd, f); arg != "" {
			label += " " + arg
		}
		body := f.Usage
		if f.Name == "select" && cmd.Name() != "plan" {
			body = "按清单筛选设备，例如 id=edge-a 或 site=dc1，可重复指定"
		}
		if f.Name == "environment" {
			body = "读取具名环境的设备清单与缓存，按 --select 或 --host 选择设备"
		}
		if f.Name == "format" && (cmd.Name() == "search" || cmd.Name() == "health") {
			body = "报告格式，可选 text、markdown 或 json"
		}
		if d := f.DefValue; d != "" && d != "false" && d != "0" && d != "[]" {
			body += "（默认 " + d + "）"
		}
		i := helpSection(cmd, f.Name)
		sections[i] = append(sections[i], row{label, body})
	})
	var out strings.Builder
	for i, title := range [...]string{"访问需求与筛选", "配置来源与设备连接", "变更与执行", "报告与导出", "本地设置", "操作选项"} {
		if len(sections[i]) == 0 {
			continue
		}
		out.WriteString("\n\n" + title)
		for _, r := range sections[i] {
			out.WriteString("\n  " + padRight(r.label, 29) + "  " + r.usage)
		}
	}
	return out.String()
}

func helpSection(cmd *cobra.Command, name string) int {
	if name == "select" && cmd.Name() != "plan" {
		return 1
	}
	if name == "file" && cmd.Name() == "search" {
		return 0
	}
	if name == "name" && snapshotNameFlag(cmd) {
		return 1
	}
	switch name {
	case "src", "dst", "service", "from-zone", "to-zone", "virtual-router", "at", "strict", "resolve", "user", "url-category", "ip", "addr", "include-any", "cluster", "min-window":
		return 0
	case "environment", "env-file", "live", "offline", "host", "ssh-user", "port", "known-hosts", "command-timeout", "vendor", "config", "inventory", "snapshot-name", "snapshot-store", "backup-dir", "timezone", "predefined-service", "file", "hits", "command":
		return 1
	case "name", "description", "no-design", "no-log", "nat", "nat-ip", "nat-port", "egress", "until", "schedule", "apply", "yes", "plan-file", "refresh-snapshot", "journal", "authz", "lease-ttl", "to", "mapping", "select":
		return 2
	case "verbose", "format", "json", "dump", "out", "plan-out", "init-mapping":
		return 3
	case "settings", "no-settings":
		return 4
	default:
		return 5
	}
}

func snapshotNameFlag(cmd *cobra.Command) bool {
	return cmd.Name() == "collect" || cmd.Name() == "hits" || cmd.HasParent() && (cmd.Parent().Name() == "snapshot" || cmd.Parent().Name() == "hits")
}

// flagOperands describes values in operator terms. Only the ticket file
// and the name of a policy or snapshot depend on the selected command.
var flagOperands = map[string]string{
	"src": "地址", "dst": "地址", "addr": "地址", "ip": "地址", "nat-ip": "地址",
	"host": "管理地址", "port": "端口", "ssh-user": "登录账号", "user": "用户或用户组",
	"service": "服务", "from-zone": "安全区域", "to-zone": "安全区域", "virtual-router": "虚拟路由器",
	"vendor": "厂商", "to": "厂商", "format": "格式", "inventory": "清单", "timezone": "时区",
	"config": "文件", "hits": "文件", "settings": "文件", "mapping": "文件", "init-mapping": "文件",
	"known-hosts": "文件", "authz": "文件", "predefined-service": "文件", "plan-file": "文件",
	"backup-dir": "目录", "snapshot-store": "目录", "plan-out": "目录", "out": "目录", "journal": "目录",
	"at": "时刻", "until": "有效期", "url-category": "分类", "description": "说明", "schedule": "时间计划",
	"min-window": "时长", "lease-ttl": "时长", "command-timeout": "时长",
	"nat": "类型", "nat-port": "端口", "egress": "出接口", "select": "发现编号", "cluster": "集群名",
	"environment": "环境名", "env-file": "文件", "snapshot-name": "快照名", "refresh-snapshot": "快照名",
}

func flagOperand(cmd *cobra.Command, f *pflag.Flag) string {
	if f.NoOptDefVal != "" {
		return ""
	}
	switch f.Name {
	case "select":
		if cmd.Name() != "plan" {
			return "设备选择器"
		}
		return "发现编号"
	case "file":
		if cmd.Name() == "search" {
			return "工单.csv"
		}
		return "计数文件"
	case "name":
		if snapshotNameFlag(cmd) {
			return "快照名"
		}
		return "策略名"
	default:
		return flagOperands[f.Name]
	}
}
