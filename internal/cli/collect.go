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
			if o.profile == nil || o.fixedSet != nil || o.read.Offline {
				return &usageError{errors.New("collect 需要设备环境和联机读取")}
			}
			o.forceCollect = true
			loaded, _, err := o.loadEnvironment(cmd.Context())
			if err != nil {
				return err
			}
			if o.json {
				return o.writeReadResult(cmd, summarize(loaded.Config, loaded.Firewall))
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), o.evidence.Device, loaded.Firewall.Fingerprint())
			return err
		},
	}
	o.read.Bind(cmd)
	return cmd
}

func defaultStore(getenv func(string) string) string { return dataDir(getenv, "hits", "firemon-hits") }
