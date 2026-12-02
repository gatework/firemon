package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/bootstrap"
)

func newServicesCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:     "predefined-service",
		Short:   "核对分析使用的预定义服务及协议端口",
		Long:    "按厂商或配置文件查看分析引擎采用的服务名与协议端口映射。设备型号和版本可能影响预定义服务，可用 --predefined-service 提供已核对的服务表。选择快照时显示建立该配置基线时记录的定义。",
		Example: "  firemon predefined-service --vendor hillstone --format json\n  firemon predefined-service --snapshot-name edge-a",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.snapshot == "" && o.vendor == "" && o.file == "" {
				return &usageError{errors.New("请用 --vendor 指定厂商、--config 指定备份，或用 --snapshot-name 选择已记录的服务表")}
			}
			var p bootstrap.Platform
			var err error
			if o.snapshot != "" {
				_, p, err = o.loadSnapshot(cmd.Context())
			} else {
				p, err = o.platform(cmd.Context())
			}
			if err != nil {
				return err
			}
			if o.json {
				return writeJSON(cmd.OutOrStdout(), p.Services)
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
			pr.table("服务\t端口", rows)
			return pr.err
		},
	}
}

// serviceBook reads --predefined-service; nil means the vendor default.
func (o *options) serviceBook() (firemon.ServiceBook, error) {
	if o.book == "" {
		return nil, nil //nolint:nilnil // a nil book selects the vendor default
	}
	raw, err := os.ReadFile(o.book)
	if err != nil {
		return nil, &usageError{err}
	}
	book, err := firemon.ParseServiceBook(raw)
	if err != nil {
		return nil, &usageError{err}
	}
	return book, nil
}

// snapshotPlatform uses the book that produced the saved policy. An
// explicitly supplied book must agree before it can describe that policy.
func snapshotPlatform(s filestore.Snapshot, requested firemon.ServiceBook) (bootstrap.Platform, error) {
	p, err := bootstrap.Lookup(s.Vendor, s.Config.Location, s.ServiceBook)
	if err != nil {
		return bootstrap.Platform{}, err
	}
	for _, name := range requested.Names() {
		want, _ := requested.Lookup(name)
		got, ok := p.Services.Lookup(name)
		if !ok || !got.Equal(want) {
			return bootstrap.Platform{}, &usageError{fmt.Errorf("--predefined-service 中的 %q 与快照 %s 的服务表不符；如需修改，请用新服务表重新采集", name, s.Device)}
		}
	}
	return p, nil
}
