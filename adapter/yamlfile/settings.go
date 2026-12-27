package yamlfile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
)

// Settings are the operator's defaults, read from the user configuration
// file (config/firemon.yml in the selected environment), so that everyday
// commands need no repeated flags.
type Settings struct {
	File        `yaml:",inline"`
	Environment string `yaml:"environment,omitempty"`
	Snapshot    string `yaml:"snapshot,omitempty"`
	Topology    string `yaml:"topology,omitempty"`
	Parallel    int    `yaml:"parallel,omitempty"`
	Snapshots   string `yaml:"snapshots,omitempty"`
	// Timezone is the IANA zone of the devices' schedules.
	Timezone string `yaml:"timezone,omitempty"`
	// LogSetting is the log forwarding profile new PAN-OS rules use.
	LogSetting string `yaml:"log_setting,omitempty"`
}

// HasTopology reports an explicit roster, including an explicitly empty list.
func (s Settings) HasTopology() bool {
	return s.Firewalls != nil || s.CloudTargets != nil || s.ExcludeRouteOwnership != nil || s.IgnoreOwnershipRoutes != nil
}

// LoadSettings reads a settings file; a missing file is the zero value.
func LoadSettings(ctx context.Context, path string) (Settings, error) {
	raw, _, err := bootstrap.ReadFile(ctx, path, true)
	if err != nil {
		return Settings{}, fmt.Errorf("yamlfile: %w", err)
	}
	return ParseSettings(raw)
}

// ParseSettings decodes settings; unknown keys are errors.
func ParseSettings(raw []byte) (Settings, error) {
	var s Settings
	if err := bootstrap.DecodeYAML(raw, &s); err != nil {
		var legacy struct {
			Inventory yaml.Node `yaml:"inventory"`
		}
		if yaml.Unmarshal(raw, &legacy) == nil && !legacy.Inventory.IsZero() {
			return Settings{}, fmt.Errorf("yamlfile: 旧版 inventory 请迁移到环境设备清单或 topology，临时忽略旧配置可用 --no-settings: %w", err)
		}
		return Settings{}, fmt.Errorf("yamlfile: settings: %w", err)
	}
	if s.HasTopology() {
		if s.Topology != "" {
			return Settings{}, errors.New("yamlfile: topology 与内嵌 firewalls/cloud_targets 不能同时设置")
		}
		if err := s.validate(); err != nil {
			return Settings{}, err
		}
		if len(s.Firewalls)+len(s.CloudTargets) == 0 {
			return Settings{}, errors.New("yamlfile: 内嵌拓扑至少需要一台防火墙或一个云策略表")
		}
	}
	if s.Parallel < 0 || s.Parallel > batch.MaxWorkers {
		return Settings{}, fmt.Errorf("yamlfile: parallel 需要在 1 至 %d 之间", batch.MaxWorkers)
	}
	if s.Timezone != "" {
		if _, err := time.LoadLocation(s.Timezone); err != nil {
			return Settings{}, errors.New("yamlfile: timezone 需要有效的 IANA 时区名称")
		}
	}
	return s, nil
}
