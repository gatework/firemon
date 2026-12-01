package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
)

// Environment variables holding credentials; credentials are never flags.
const envPassword = "FIREMON_PASSWORD"

// deviceFlags select the device to read or change.
type deviceFlags struct {
	host       string
	user       string
	port       int
	knownHosts string
	timeout    time.Duration
}

func (d *deviceFlags) register(cmd *cobra.Command) {
	f := cmd.PersistentFlags()
	f.StringVar(&d.host, "host", "", "设备地址")
	f.StringVar(&d.user, "ssh-user", "", "设备 SSH 登录用户，查询时可另外指定策略匹配用户")
	f.StringVar(&d.user, "user", "", "登录用户；密码从环境变量 "+envPassword+" 读取")
	f.IntVar(&d.port, "port", 22, "设备 SSH 端口")
	f.StringVar(&d.knownHosts, "known-hosts", "", "SSH known_hosts 文件（默认使用当前用户的）")
	f.DurationVar(&d.timeout, "command-timeout", 2*time.Minute, "单条设备命令的超时时间")
}

func (d *deviceFlags) client(p bootstrap.Platform, deps *Deps) (*netconnector.Client, error) {
	s := netconnector.SSHConfig{Host: d.host, Username: d.user, Port: d.port, KnownHosts: d.knownHosts, CommandTimeout: d.timeout,
		HAStateCommand: p.HAStateCommand, HARole: p.HARole}
	if err := bootstrap.ConfigureLiveSSH(&s, p.Vendor, deps.Getenv, deps.Environ); err != nil {
		return nil, &usageError{err}
	}
	return netconnector.NewSSH(p.Vendor, s, p.Parse)
}
