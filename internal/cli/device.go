package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"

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
	f.StringVar(&d.host, "host", "", "设备管理 `IP`，在线读取时用于 SSH，本地导入或方案导出时用于标识设备")
	f.StringVar(&d.user, "ssh-user", "", "SSH 登录`账号`，密码从 "+envPassword+" 读取")
	f.IntVar(&d.port, "port", 22, "设备 SSH 端口")
	f.StringVar(&d.knownHosts, "known-hosts", "", "SSH known_hosts `文件`（默认使用环境 config/known_hosts）")
	f.DurationVar(&d.timeout, "command-timeout", 2*time.Minute, "单条设备命令的超时时间")
}

// validateDeviceFlags checks explicit device parameters before settings, host keys or backups are read.
func (o *options) validateDeviceFlags(cmd *cobra.Command) error {
	flags := cmd.Flags()
	if flags.Changed("environment") && strings.TrimSpace(o.read.Environment) == "" {
		return &usageError{errors.New("--environment 需要具名环境的名称")}
	}
	if flags.Changed("host") {
		// netconnector.Target uses the same IP grammar after selecting a vendor.
		if _, err := netip.ParseAddr(o.device.host); err != nil {
			return &usageError{fmt.Errorf("--host %q 无效，请填写设备的 IPv4 或 IPv6 管理地址", o.device.host)}
		}
	}
	if flags.Changed("port") && (o.device.port < 1 || o.device.port > 65535) {
		return &usageError{errors.New("--port 需要 1 至 65535 之间的 SSH 端口")}
	}
	if flags.Changed("command-timeout") && o.device.timeout <= 0 {
		return &usageError{errors.New("--command-timeout 必须大于 0，例如 30s 或 2m")}
	}
	if flags.Changed("vendor") {
		_, err := vendor("--vendor", o.vendor)
		return err
	}
	return nil
}

func (o *options) deviceClient(p bootstrap.Platform, zone string) (*netconnector.Client, error) {
	return o.profileDeviceClient(p, zone, nboot.SSHSettings{})
}

func (o *options) profileDeviceClient(p bootstrap.Platform, zone string, ssh nboot.SSHSettings) (*netconnector.Client, error) {
	d := o.device
	knownHosts, err := o.deps.layout().ManagedKnownHosts(cmp.Or(d.knownHosts, ssh.KnownHosts))
	if err != nil {
		return nil, &usageError{err}
	}
	s := netconnector.SSHConfig{SSH: ssh, Host: d.host, Username: d.user, Port: d.port, KnownHosts: knownHosts, CommandTimeout: d.timeout,
		HAStateCommand: p.HAStateCommand, HARole: p.HARole}
	if err := bootstrap.ConfigureLiveSSH(&s, p.Vendor, o.deps.Getenv, o.deps.Environ); err != nil {
		return nil, &usageError{err}
	}
	return netconnector.NewSSHWithParser(p.Vendor, s, o.configParser(p, zone))
}
