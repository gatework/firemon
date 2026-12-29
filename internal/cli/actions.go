package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// Each action uses the same Cobra handler, argument validation and result schema
// as its native operation. An input is either a named flag or a positional file/ID.
type action struct {
	flag, path, input, usage string
}

const operand = "--"

var actionMenus = map[string][]action{
	"config": {
		{"inspect", "parse", "", ""}, {"objects", "objects", "", ""}, {"ip", "usage", "addr", "地址"},
		{"services", "predefined-service", "", ""}, {"suggest-zones", "zones suggest", "", ""},
	},
	"audit": {
		{"rules", "audit", "", ""}, {"score", "health", "", ""},
		{"candidates", "converge", "", ""}, {"plan", "converge plan", "", ""},
	},
	"order":    {{"verify", "order verify", operand, "工单文件"}},
	"hits":     {{"show", "hits show", "name", "成员名"}, {"collect", "hits collect", "", ""}, {"import", "hits import", "file", "计数文件 --name 成员名"}},
	"cache":    {{"status", "cache status", "", ""}, {"import", "cache import", operand, "备份路径"}},
	"snapshot": {{"list", "snapshot list", "", ""}, {"show", "snapshot show", operand, "快照ID"}},
	"settings": {{"show", "settings show", "", ""}, {"validate", "settings validate", "", ""}, {"import", "settings import", operand, "设置文件"}},
}

type operation struct {
	action
	command *cobra.Command
	flags   *pflag.FlagSet
}

type actionMenu struct {
	operations []operation
	// audit also runs directly as a rules audit.
	defaultAction *operation
}

// Bind the public action flags after the suite has registered inherited flags.
// Keep the native commands for linked operators and existing suite scripts.
func bindActionMenus(root *cobra.Command) map[*cobra.Command]*actionMenu {
	menus := make(map[*cobra.Command]*actionMenu, len(actionMenus))
	for name, actions := range actionMenus {
		group, _, _ := root.Find([]string{name})
		if group.Annotations == nil {
			group.Annotations = make(map[string]string)
		}
		group.Annotations["gatework.dev/dispatch"] = "true"
		menu := &actionMenu{}
		menus[group] = menu
		for _, a := range actions {
			cmd, rest, err := root.Find(strings.Fields(a.path))
			if err != nil || len(rest) != 0 {
				panic("unknown firemon operation: " + a.path)
			}
			flags := pflag.NewFlagSet(a.path, pflag.ContinueOnError)
			flags.AddFlagSet(cmd.LocalFlags())
			flags.AddFlagSet(cmd.InheritedFlags())
			menu.operations = append(menu.operations, operation{a, cmd, flags})
		}
		for i := range menu.operations {
			op := &menu.operations[i]
			if op.command == group {
				menu.defaultAction = op
			}
			if op.input == "" {
				group.Flags().Bool(op.flag, false, op.command.Short)
			} else {
				group.Flags().String(op.flag, "", op.command.Short)
			}
			var conflicts []string
			for _, other := range actions {
				if other.flag != op.flag {
					conflicts = append(conflicts, other.flag)
				}
			}
			ncli.SetFlagContract(group.Flag(op.flag), ncli.FlagContract{Exclusive: conflicts})
			op.flags.VisitAll(func(f *pflag.Flag) {
				if f.Name != op.input && group.Flag(f.Name) == nil {
					group.Flags().AddFlag(f)
				}
			})
		}
	}
	return menus
}

type flagArgument struct {
	flag  *pflag.Flag
	value string
}

type actionRequest struct {
	operation   *operation
	input, help string
	flags       []flagArgument
}

func (r *actionRequest) record(m *actionMenu, f *pflag.Flag, value string) error {
	if f.Name == "help" || f.Name == "help-all" {
		enabled, err := strconv.ParseBool(value)
		if enabled && r.help != "help-all" {
			r.help = f.Name
		}
		return err
	}
	for i := range m.operations {
		op := &m.operations[i]
		if f.Name != op.flag {
			continue
		}
		if r.operation != nil {
			return fmt.Errorf("每次只选一个操作：--%s、--%s", r.operation.flag, op.flag)
		}
		r.operation, r.input = op, value
		return r.validateSelector()
	}
	r.flags = append(r.flags, flagArgument{f, value})
	return nil
}

func (r *actionRequest) validateSelector() error {
	if r.operation.input == "" {
		if yes, err := strconv.ParseBool(r.input); err != nil || !yes {
			return fmt.Errorf("请用 --%s 选择操作", r.operation.flag)
		}
		return nil
	}
	switch r.input {
	case "--help-all":
		r.help = "help-all"
	case "-h", "--help":
		r.help = "help"
	default:
		if strings.TrimSpace(r.input) == "" || strings.HasPrefix(r.input, "-") {
			return fmt.Errorf("--%s 需要一个值，以 - 开头的文件路径请加 ./", r.operation.flag)
		}
	}
	return nil
}

// Keep only presentation options when translating an action to group help.
// No operational flag should reach a handler from this branch.
func (r *actionRequest) helpArgs(group string) []string {
	args := []string{group, "--" + r.help}
	for _, arg := range r.flags {
		if name := arg.flag.Name; name == "json" || name == "format" {
			args = append(args, "--"+name+"="+arg.value)
		}
	}
	return args
}

// Resolve the action before loading settings. Only its own handler parses and
// sets option values, including repeated flags and shorthand counts.
func (m *actionMenu) resolve(group *cobra.Command, args []string) (*operation, []string, error) {
	var request actionRequest
	err := group.Flags().ParseAll(args, func(f *pflag.Flag, value string) error {
		return request.record(m, f, value)
	})
	if err != nil {
		return request.operation, nil, &usageError{err}
	}
	if group.Flags().NArg() != 0 {
		extra := term.SingleLine(group.Flags().Arg(0))
		if request.help != "" {
			return nil, nil, &usageError{fmt.Errorf("未知帮助主题 %s %s", group.CommandPath(), extra)}
		}
		return nil, nil, &usageError{fmt.Errorf("多余的位置参数 %q，请用 %s --help 查看用法", extra, group.CommandPath())}
	}
	if request.help != "" {
		return request.operation, request.helpArgs(group.Name()), nil
	}
	op := request.operation
	if op == nil {
		op = m.defaultAction
	}
	if op == nil {
		if len(request.flags) == 0 {
			return nil, []string{group.Name(), "--help"}, nil
		}
		return nil, nil, &usageError{fmt.Errorf("请选择操作，见 %s --help", group.CommandPath())}
	}
	argv := strings.Fields(op.path)
	for _, arg := range request.flags {
		f := arg.flag
		if op.flags.Lookup(f.Name) == nil || f.Name == op.input {
			return op, nil, &usageError{fmt.Errorf("--%s 不适用于 %s --%s", f.Name, group.CommandPath(), op.flag)}
		}
		option := "--" + f.Name
		if f.NoOptDefVal == "" || arg.value != f.NoOptDefVal {
			option += "=" + arg.value
		}
		argv = append(argv, option)
	}
	switch op.input {
	case operand:
		argv = append(argv, "--", request.input)
	case "":
	default:
		argv = append(argv, "--"+op.input+"="+request.input)
	}
	return op, argv, nil
}
