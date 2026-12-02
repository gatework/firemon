package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"
)

// usageTemplate is cobra's usage template in Chinese.
const usageTemplate = `用法：{{if .Runnable}}
  {{.UseLine | zhUse}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [命令]{{end}}{{if gt (len .Aliases) 0}}

别名：
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

示例：
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

可用命令：{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{.Title}}{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

其他命令：{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{operatorFlags .}}{{if .HasHelpSubCommands}}

其他帮助主题：{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

用 "{{.CommandPath}} [命令] --help" 查看命令的详细说明。{{end}}
`

// registerTemplateFuncs adds the template functions once: cobra keeps
// them in a package-level map.
var registerTemplateFuncs = sync.OnceFunc(func() {
	cobra.AddTemplateFunc("operatorFlags", operatorFlags)
	cobra.AddTemplateFunc("zhUse", func(s string) string { return strings.ReplaceAll(s, "[flags]", "[参数]") })
})

// localizeHelp makes the generated help, the help flag and the built-in
// help and completion commands read in Chinese.
func localizeHelp(root *cobra.Command) {
	registerTemplateFuncs()
	root.SetUsageTemplate(usageTemplate)
	groupCommands(root)
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasParent() && c.HasSubCommands() && !c.Runnable() {
			c.Args = groupArgs
			c.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
		}
		c.InitDefaultHelpFlag()
		if f := c.Flags().Lookup("help"); f != nil {
			f.Usage = "显示帮助"
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	root.SetHelpCommand(&cobra.Command{
		Use:   "help [命令]",
		Short: "显示任一命令的帮助",
		RunE: func(c *cobra.Command, args []string) error {
			cmd, rest, err := c.Root().Find(args)
			if err != nil || len(rest) != 0 {
				return &usageError{fmt.Errorf("未知的帮助主题 %q，请运行 firemon --help 查看可用命令", strings.Join(args, " "))}
			}
			cmd.InitDefaultHelpFlag()
			return cmd.Help()
		},
	})
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(&cobra.Command{
		Use:       "completion [bash|zsh|fish|powershell]",
		Short:     "生成 shell 自动补全脚本",
		Args:      usageArgs(cobra.ExactArgs(1)),
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		RunE: func(c *cobra.Command, args []string) error {
			out := c.OutOrStdout()
			switch args[0] {
			case "bash":
				return c.Root().GenBashCompletionV2(out, true)
			case "zsh":
				return c.Root().GenZshCompletion(out)
			case "fish":
				return c.Root().GenFishCompletion(out, true)
			case "powershell":
				return c.Root().GenPowerShellCompletionWithDesc(out)
			default:
				return &usageError{errors.New("请选择需要补全的 shell，可选 bash、zsh、fish 或 powershell")}
			}
		},
	})
	root.InitDefaultHelpCmd()
	walk(root)
}

// commandGroups arranges the commands by what operators do with them.
var commandGroups = []struct {
	group    cobra.Group
	commands []string
}{
	{cobra.Group{ID: "baseline", Title: "配置与设备基线"}, []string{"collect", "snapshot", "cache", "parse", "settings"}},
	{cobra.Group{ID: "access", Title: "访问核查与路径定位"}, []string{"search", "nat", "usage", "zones", "predefined-service"}},
	{cobra.Group{ID: "change", Title: "变更设计与执行"}, []string{"block", "migrate", "deploy"}},
	{cobra.Group{ID: "govern", Title: "审计、收敛与命中分析"}, []string{"health", "audit", "converge", "hits"}},
}

func groupCommands(root *cobra.Command) {
	for _, g := range commandGroups {
		root.AddGroup(&g.group)
		for _, c := range root.Commands() {
			if slices.Contains(g.commands, c.Name()) {
				c.GroupID = g.group.ID
			}
		}
	}
}

// groupArgs makes a misspelled subcommand a usage error even on groups that
// otherwise display help with exit code zero.
func groupArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return &usageError{fmt.Errorf("未知子命令 %q，请用 %s --help 查看可用操作", args[0], cmd.CommandPath())}
	}
	return nil
}
