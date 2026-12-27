package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	nboot "github.com/gatework/netops/v2/bootstrap"
)

// SoleDeviceEnvironment finds the one named inventory profile when no default was selected.
// Device inventories themselves can live beside their profile and also end in .yml.
func SoleDeviceEnvironment(ctx context.Context, layout nboot.Env) (*nboot.Environment, error) {
	dir := filepath.Join(layout.ConfigDir(), "environments")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // No device environment configured.
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".yml")
		if !ok || entry.IsDir() || name == "" || layout.EnvironmentDir(name) == "" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > nboot.MaxFileBytes {
			continue
		}
		body, _, err := nboot.ReadFile(ctx, path, false)
		if err != nil {
			return nil, err
		}
		var header struct {
			Inventory string `yaml:"inventory"`
		}
		if yaml.Unmarshal(body, &header) == nil && header.Inventory != "" {
			names = append(names, name)
		}
	}
	switch len(names) {
	case 0:
		return nil, nil //nolint:nilnil // No device environment configured.
	case 1:
		return layout.ReadEnvironment(ctx, "", names[0])
	default:
		return nil, fmt.Errorf("有多个设备环境（%s）。请在 firemon.yml 设置 environment 作为默认环境，或用 --environment 临时选择", strings.Join(names, "、"))
	}
}
