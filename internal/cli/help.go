package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// StartupCommands includes the action flags that the native CLI accepts.
// It is used only for parsing startup errors and help, never for execution.
func StartupCommands() *cobra.Command {
	root := OperatorCommands()
	ncli.Configure(root)
	bindFullHelp(root)
	bindActionMenus(root)
	return root
}

func executeCLI(ctx context.Context, root *cobra.Command, args []string, program string) (*cobra.Command, error) {
	root.InitDefaultHelpCmd()
	help, _, _ := root.Find([]string{"help"})
	var topic string
	var fullHelp bool
	help.Flags().StringVar(&topic, "command", "", "选择命令")
	help.Flags().BoolVar(&fullHelp, "all", false, "显示全部参数")
	help.Flags().Lookup("all").Hidden = true
	help.RunE = func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("command") {
			if len(args) > 0 {
				return &usageError{errors.New("请用 --command 指定一个命令")}
			}
			args = []string{topic}
		}
		return ncli.ShowHelp(cmd, args)
	}
	shell, _, _ := root.Find([]string{"completion"})
	var shellName string
	shell.Flags().StringVar(&shellName, "shell", "", "bash、zsh、fish 或 powershell")
	runShell, validateShell := shell.RunE, shell.Args
	shell.Args = usageArgs(func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("shell") && len(args) == 0 && shellName != "" {
			return validateShell(cmd, []string{shellName})
		}
		if !cmd.Flags().Changed("shell") && len(args) == 1 {
			return validateShell(cmd, args)
		}
		return errors.New("请用 completion --shell 指定 shell")
	})
	shell.RunE = func(cmd *cobra.Command, args []string) error {
		if shellName != "" {
			args = []string{shellName}
		}
		return runShell(cmd, args)
	}

	bindFullHelp(root)
	menus := bindActionMenus(root)
	cmd, rest, _ := root.Find(args)
	var selected *operation
	if menu := menus[cmd]; menu != nil {
		var err error
		selected, args, err = menu.resolve(cmd, rest)
		if err != nil {
			if selected != nil {
				return selected.command, err
			}
			return cmd, err
		}
	}
	root.SetArgs(args)
	out := ncli.CheckedWriter(root.OutOrStdout())
	root.SetOut(out)
	var helpErr error
	root.SetHelpFunc(func(c *cobra.Command, _ []string) {
		if c.HasSubCommands() && c.Use == c.Name() && c.Flags().NArg() > 0 {
			helpErr = fmt.Errorf("%w: 未知帮助主题 %s %s", ncli.ErrUsage, c.CommandPath(), term.SingleLine(c.Flags().Arg(0)))
			return
		}
		if handled, err := ncli.WriteMachineHelp(c); handled {
			helpErr = err
			return
		}
		printCommandHelp(out, c, menus[c], selected, term.ShellCommand([]string{cmp.Or(program, root.Name())}), fullHelp || c.Flags().Changed("help-all"))
		fmt.Fprintf(out, "\n命令目录  %s commands --json\n项目主页  %s\n", c.Root().Name(), ncli.ProjectURL)
	})
	cmd, err := root.ExecuteContextC(ctx)
	if writeErr := out.Err(); writeErr != nil {
		return cmd, fmt.Errorf("写入标准输出失败: %w", writeErr)
	}
	return cmd, errors.Join(err, helpErr)
}

func bindFullHelp(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	help := cmd.Flags().Lookup("help")
	help.Usage = "查看帮助"
	alias := cmd.Flags().VarPF(help.Value, "help-all", "", "显示全部参数")
	alias.NoOptDefVal, alias.Hidden = "true", true
	for _, child := range cmd.Commands() {
		bindFullHelp(child)
	}
}

// The synopsis documents operands. Option tables use only the registered
// flag names, so a type or value placeholder never becomes an extra column.
func printCommandHelp(out io.Writer, cmd *cobra.Command, menu *actionMenu, selected *operation, program string, full bool) {
	path := program + strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name())
	target := cmd
	if selected != nil && menu != nil {
		target = selected.command
	} else {
		selected = nil
	}
	fmt.Fprintln(out, cmp.Or(strings.TrimSpace(target.Long), target.Short))
	fmt.Fprintln(out, "\n用法：")
	for _, line := range usageLines(cmd, menu, selected, path) {
		fmt.Fprintln(out, "  "+line)
	}

	example := target.Example
	if example == "" && menu != nil && selected == nil {
		example = menuExample(cmd.Name())
	}
	if example != "" {
		fmt.Fprintln(out, "\n示例：")
		for line := range strings.SplitSeq(strings.TrimSpace(example), "\n") {
			line = strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(line, cmd.Root().Name()+" "); ok {
				line = program + " " + rest
			}
			fmt.Fprintln(out, "  "+line)
		}
	}
	hasChildren := selected == nil && cmd.HasAvailableSubCommands()
	if hasChildren {
		printSubcommands(out, cmd)
	}
	if cmd.CommandPath() == "firemon nat" && !full {
		flags := pflag.NewFlagSet("nat", pflag.ContinueOnError)
		flags.SortFlags = false
		for _, name := range []string{"ip", "dst", "service", "verbose"} {
			flags.AddFlag(cmd.Flag(name))
		}
		writeFlagSection(out, "操作选项：", flags, func(*pflag.Flag) bool { return true })
		fmt.Fprintf(out, "\n全部参数见 %s --help-all\n", path)
		return
	}
	printCommandFlags(out, cmd, selected)
	if hasChildren {
		fmt.Fprintf(out, "\n运行 \"%s <子命令> --help\" 查看子命令用法。\n", path)
	}
}

func usageLines(cmd *cobra.Command, menu *actionMenu, selected *operation, path string) []string {
	if selected != nil {
		return []string{path + " " + selected.syntax() + " [参数]"}
	}
	if !cmd.HasParent() {
		return []string{path + " [命令]"}
	}
	var lines []string
	if cmd.HasAvailableSubCommands() {
		lines = append(lines, path+" [命令]")
	}
	switch {
	case menu != nil:
		lines = append(lines, path+" "+menu.synopsis()+" [参数]")
	case cmd.Name() == "completion":
		lines = append(lines, path+" --shell 名称 [参数]")
	case cmd.Name() == "help":
		lines = append(lines, path+" [子命令] [参数]")
	case len(lines) == 0:
		lines = append(lines, path+strings.TrimPrefix(cmd.Use, cmd.Name())+" [参数]")
	}
	return lines
}

func (m *actionMenu) synopsis() string {
	var choices []string
	for _, op := range m.operations {
		choices = append(choices, op.syntax())
	}
	if len(choices) == 1 {
		return choices[0]
	}
	choice := strings.Join(choices, " | ")
	if m.defaultAction != nil {
		return "[" + choice + "]"
	}
	return "(" + choice + ")"
}

func (op operation) syntax() string {
	return strings.TrimSpace("--" + op.flag + " " + op.usage)
}

func printSubcommands(out io.Writer, cmd *cobra.Command) {
	write := func(title, group string) {
		first := true
		for _, child := range cmd.Commands() {
			if child.GroupID != group || (!child.IsAvailableCommand() && child.Name() != "help") {
				continue
			}
			if first {
				fmt.Fprintln(out, "\n"+title)
				first = false
			}
			fmt.Fprintf(out, "  %-*s %s\n", child.NamePadding(), child.Name(), child.Short)
		}
	}
	if len(cmd.Groups()) == 0 {
		write("子命令：", "")
		return
	}
	for _, group := range cmd.Groups() {
		write(group.Title, group.ID)
	}
}

// Classify each effective flag by the command that owns it. A command can
// shadow a root flag, for example search supports its own report formats.
func printCommandFlags(out io.Writer, cmd *cobra.Command, selected *operation) {
	target := cmd
	flags := cmd.Flags()
	skip := ""
	if selected != nil {
		target = selected.command
		flags = pflag.NewFlagSet(selected.path, pflag.ContinueOnError)
		flags.AddFlagSet(selected.flags)
		flags.AddFlag(cmd.Flag(selected.flag))
		skip = selected.input
	}
	inherited := target.InheritedFlags()
	writeFlagSection(out, "操作选项：", flags, func(f *pflag.Flag) bool {
		return f.Name != skip && inherited.Lookup(f.Name) != f
	})
	writeFlagSection(out, "全局参数：", flags, func(f *pflag.Flag) bool {
		return f.Name != skip && inherited.Lookup(f.Name) == f
	})
}

func writeFlagSection(out io.Writer, title string, flags *pflag.FlagSet, include func(*pflag.Flag) bool) {
	first := true
	w := tabwriter.NewWriter(out, 0, 4, 3, ' ', 0)
	flags.VisitAll(func(f *pflag.Flag) {
		if f.Hidden || !include(f) {
			return
		}
		if first {
			fmt.Fprintln(out, "\n"+title)
			first = false
		}
		prefix := "    "
		if f.Shorthand != "" && f.ShorthandDeprecated == "" {
			prefix = "-" + f.Shorthand + ", "
		}
		fmt.Fprintf(w, "  %s--%s\t%s\n", prefix, f.Name, flagDescription(f))
	})
	// executeCLI checks the destination for write errors.
	_ = w.Flush()
}

func flagDescription(f *pflag.Flag) string {
	_, description := pflag.UnquoteUsage(f)
	switch f.DefValue {
	case "", "0", "false", "0s", "[]":
		return description
	}
	if strings.Contains(description, "默认") {
		return description
	}
	return description + "（默认 " + f.DefValue + "）"
}

func menuExample(name string) string {
	switch name {
	case "config":
		return "firemon config --ip 192.0.2.5"
	case "order":
		return "firemon order --verify ./plans/ticket.order"
	case "hits":
		return "firemon hits --show edge-a"
	case "settings":
		return "firemon settings --show"
	case "snapshot":
		return "firemon snapshot --list"
	case "cache":
		return "firemon cache --status"
	}
	return ""
}
