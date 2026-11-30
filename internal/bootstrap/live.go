package bootstrap

import (
	"cmp"
	"errors"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
)

// ConfigureLiveSSH fills device credentials and recording settings from the CLI environment.
func ConfigureLiveSSH(s *netconnector.SSHConfig, vendor firemon.Vendor, getenv func(string) string, environ map[string]string) error {
	platform, err := netconnector.PlatformKey(vendor)
	if err != nil {
		return err
	}
	prefix := "NC_" + strings.ToUpper(platform) + "_"
	field := func(name string) string { return cmp.Or(getenv(prefix+name), getenv("NC_DEVICE_"+name)) }
	s.Username = cmp.Or(s.Username, field("USERNAME"))
	if s.Host == "" || s.Username == "" {
		return errors.New("请用 --config 指定配置文件，或用 --host 和 --user 登录设备读取")
	}
	s.IdentityFile = cmp.Or(s.IdentityFile, field("IDENTITY_FILE"))
	s.KeyPassphrase = cmp.Or(s.KeyPassphrase, field("KEY_PASSPHRASE"))
	s.Password = cmp.Or(s.Password, getenv("FIREMON_PASSWORD"), field("PASSWORD"))
	s.EnablePassword = cmp.Or(s.EnablePassword, getenv("FIREMON_ENABLE_PASSWORD"), field("ENABLE_PASSWORD"))
	return s.SetRecorderFromEnv(environ)
}
