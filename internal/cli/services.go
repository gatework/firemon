package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
)

func newServicesCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:     "predefined-service",
		Short:   "核对分析使用的预定义服务及协议端口",
		Long:    "按厂商或配置文件查看分析引擎采用的服务名与协议端口映射。设备型号和版本可能影响预定义服务，可用 --predefined-service 提供已核对的服务表。选择快照时显示建立该配置基线时记录的定义。",
		Example: "  firemon config --services --vendor hillstone --format json\n  firemon config --services --environment lab --snapshot ID --select id=edge-a",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.fixedSet == nil && o.vendor == "" && o.file == "" {
				return &usageError{errors.New("请用 --vendor 指定厂商，或用 --snapshot 和 --select 选择设备证据")}
			}
			var p bootstrap.Platform
			var err error
			if o.fixedSet != nil {
				_, p, err = o.load(cmd.Context())
			} else {
				p, err = o.platform(cmd.Context())
			}
			if err != nil {
				return err
			}
			if o.json {
				return writeJSON(cmd, p.Services)
			}
			rows := make([][]string, 0, len(p.Services))
			for _, name := range p.Services.Names() {
				exprs := make([]string, 0, len(p.Services[name]))
				for _, e := range p.Services[name] {
					exprs = append(exprs, e.String())
				}
				rows = append(rows, []string{name, strings.Join(exprs, ",")})
			}
			pr := &printer{w: cmd.OutOrStdout()}
			pr.f("预定义服务表 · %s（%d 项）\n", p.Vendor, len(rows))
			switch {
			case o.fixedSet != nil:
				pr.f("  来源：解析快照 %s 使用的服务表\n", o.fixedSet.ID)
			case o.book != "":
				pr.f("  来源：厂商内置定义，按 %s 补充或覆盖\n", o.book)
			default:
				pr.f("  来源：厂商内置定义\n")
			}
			pr.f("\n")
			pr.table("服务名称\t协议及端口", rows)
			return pr.err
		},
	}
}

// Service overrides are read once before any fleet workers begin.
// A fixed set carries its own effective book and ignores unselected paths.
const maxServiceBookBytes = 4 << 20

func readServiceBook(ctx context.Context, path string) (firemon.ServiceBook, error) {
	raw, _, err := disk.ReadFile(ctx, path, maxServiceBookBytes)
	if err != nil {
		return nil, &usageError{err}
	}
	book, err := firemon.ParseServiceBook(raw)
	if err != nil {
		return nil, &usageError{err}
	}
	return book, nil
}
