package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

func newCollectCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use: "collect", Short: "联机读取所选防火墙的配置并更新环境缓存", Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudCollect(cmd)
			}
			if cmd.Flags().Changed("snapshot-out") {
				return &usageError{errors.New("--snapshot-out 需要选择云策略表")}
			}
			if o.profile == nil || o.fixedSet != nil || o.read.Offline {
				return &usageError{errors.New("collect 需要设备环境和联机读取")}
			}
			o.forceCollect = true
			loaded, _, err := o.loadEnvironment(cmd.Context())
			if err != nil {
				return err
			}
			if o.json {
				return o.writeReadResult(cmd, summarize(loaded))
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), o.evidence.Device, loaded.Firewall.Fingerprint())
			return err
		},
	}
	o.read.Bind(cmd)
	return cmd
}
