package cli

import (
	"cmp"
	"errors"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/v2/bootstrap"
)

// ValidateDocument checks the public document without opening a provider or store.
func ValidateDocument(env bootstrap.Env, doc bootstrap.SettingsFile) error {
	s, err := yamlfile.ParseSettings(doc.Body)
	if err != nil || !env.Managed() {
		return err
	}
	return checkStorageSettings(env, s, env.ConfigPath())
}

func checkStorageSettings(layout bootstrap.Env, settings yamlfile.Settings, file string) error {
	if settings.Environment != "" {
		return bootstrap.FieldError("environment")
	}
	if settings.Snapshots != "" {
		return bootstrap.FieldError("snapshots")
	}
	if settings.Topology != "" {
		return layout.CheckConfigPath(bootstrap.ResolvePath(settings.Topology, filepath.Dir(file), layout.Home))
	}
	return nil
}

// The CLI can export files explicitly but cannot relocate a managed writer.
func (o *options) checkManagedPaths(cmd *cobra.Command, layout bootstrap.Env, settings yamlfile.Settings) error {
	if err := checkStorageSettings(layout, settings, o.settings); err != nil {
		return err
	}
	if cmd.Flags().Changed("journal") || cmd.Flags().Changed("hits-dir") {
		return errors.New("当前环境统一管理变更和计数目录，请移除 --journal 和 --hits-dir")
	}
	if cmd.Flags().Changed("known-hosts") {
		if o.device.knownHosts == "" {
			return bootstrap.FieldError("known-hosts")
		}
		resolved, err := layout.ManagedKnownHosts(bootstrap.ResolvePath(o.device.knownHosts, ".", layout.Home))
		if err != nil {
			return err
		}
		o.device.knownHosts = resolved
	}
	paths := layout.Paths(o.environmentName)
	for _, path := range []string{
		filepath.Join(paths.Observations(), "hits"),
		filepath.Join(paths.Cache(), ".parsed"),
		filepath.Join(paths.Changes(), "publications"),
	} {
		if err := layout.CheckPath(path); err != nil {
			return err
		}
	}
	if topology := layout.Environ[envInventory]; topology != "" {
		if err := layout.CheckConfigPath(bootstrap.ResolvePath(topology, ".", layout.Home)); err != nil {
			return err
		}
	}
	return nil
}

func (o *options) hitsRoot() string {
	if layout := o.deps.layout(); layout.Managed() {
		return filepath.Join(layout.Paths(o.environmentName).Observations(), "hits")
	}
	return cmp.Or(o.hitsDirectory, filepath.Join(o.toolDir, "hits"))
}

func (o *options) counterArchive() filestore.CounterArchive {
	return filestore.CounterArchive{Root: o.store, Files: netconnector.PrivateFiles{}, ByMember: o.deps.layout().Managed()}
}
