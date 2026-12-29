package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	nboot "github.com/gatework/netops/v2/bootstrap"
)

// TopologyEnvironment finds the shared device inventory used by standalone swtele.
// Callers must restrict it to the physical members declared in the Firemon topology.
func TopologyEnvironment(ctx context.Context, layout nboot.Env) (nboot.Environment, error) {
	var profile nboot.Environment
	layout.App = "swtele"
	doc, err := layout.ReadSettings(ctx, "", false)
	if err != nil || len(doc.Body) == 0 {
		return profile, err
	}
	// Other telemetry settings do not describe device connections.
	var settings struct {
		Environment string `yaml:"environment"`
		Inventory   string `yaml:"inventory"`
		SSH         struct {
			nboot.SSHSettings `yaml:",inline"`
			JumpHost          string `yaml:"jump"` // swtele's standalone spelling
		} `yaml:"ssh"`
	}
	if err := yaml.Unmarshal(doc.Body, &settings); err != nil {
		return profile, fmt.Errorf("读取 %s 的设备清单或 SSH 设置失败", doc.Path)
	}
	if settings.Environment != "" || settings.Inventory == "" {
		return profile, nil
	}
	base := filepath.Dir(doc.Path)
	ssh := settings.SSH.SSHSettings
	ssh.Jump = cmp.Or(settings.SSH.JumpHost, ssh.Jump)
	ssh.KnownHosts = nboot.ResolvePath(ssh.KnownHosts, base, layout.Home)
	if ssh.Port < 0 || ssh.Port > 65535 || ssh.ConnectRetries < 0 || ssh.LoginTimeout < 0 || ssh.CommandTimeout < 0 {
		return profile, fmt.Errorf("%s 中的 SSH 端口、重试次数或超时时间无效", doc.Path)
	}
	profile, err = layout.StorageProfile(layout.EnvironmentName(nil))
	if err != nil {
		return profile, err
	}
	profile.Inventory = nboot.ResolvePath(settings.Inventory, base, layout.Home)
	profile.ConfigTTL, profile.SSH = nboot.DefaultConfigTTL, ssh
	return profile, nil
}
