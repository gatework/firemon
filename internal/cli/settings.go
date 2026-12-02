package cli

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cli/cachecmd"

	"github.com/gatework/firemon/adapter/yamlfile"
)

// Environment variables that set defaults for the shared flags.
const (
	envConfig = "FIREMON_CONFIG" // settings file

	envInventory = "FIREMON_TOPOLOGY" // --topology
	envTimezone  = "FIREMON_TIMEZONE" // --timezone
)

// app is firemon's name in the shared gatework layout (netops bootstrap):
// settings in ~/.gatework/firemon.yml, credentials in ~/.gatework/.env,
// data under ~/.local/share/gatework/firemon.
const app = "firemon"

// resolveDefaults fills the shared flags the command line left unset, in
// order: environment, the inventory's store, the settings file, built-in
// defaults. Everyday queries then need no flags at all. It also overlays
// the credentials file beside the settings file under the process
// environment, so FIREMON_PASSWORD may live in ~/.gatework/.env.
func (o *options) resolveDefaults(cmd *cobra.Command) error {
	if o.noSettings && cmd.Flags().Changed("settings") {
		return &usageError{fmt.Errorf("--settings 与 --no-settings 不能同时使用")}
	}
	if o.deps.Getenv == nil {
		o.deps.Getenv = func(string) string { return "" }
	}
	getenv := o.deps.Getenv
	layout := gatework(getenv)
	document, err := layout.ReadSettings(cmd.Context(), o.settings, o.noSettings)
	if err != nil {
		return &usageError{err}
	}
	path := document.Path
	o.settings = path
	var settings yamlfile.Settings
	if path != "" {
		settings, err = yamlfile.ParseSettings(document.Body)
		if err != nil {
			return &usageError{err}
		}
	}
	if cmd.Parent() != nil && cmd.Parent().Name() == "change" && cmd.Name() != "plan" {
		// Resolve credentials only after the execution and target have been checked.
		return o.applyFileDefaults(cmd, path, settings, getenv)
	}
	if cmd.Parent() != nil && (cmd.Parent().Name() == "snapshot" || cmd.Parent().Name() == "cache") {
		layout.Environ = o.deps.Environ
		o.profile, err = layout.ReadEnvironment(cmd.Context(), o.read.Environment, settings.Environment)
		return err
	}
	if err := o.resolveSnapshot(cmd, layout, settings); err != nil {
		return err
	}
	if cmd.CommandPath() == "firemon verify" {
		// Order verification reads the journal and local observations, including an optional pinned snapshot.
		return o.applyFileDefaults(cmd, path, settings, getenv)
	}
	envFile, _ := cmd.Flags().GetString("env-file")

	pinned := o.file != "" || o.fixedSet != nil || localSnapshotInput(cmd)
	fleetQuery := cmd.Name() == "search" || cmd.Name() == "nat" || cmd.Name() == "usage"

	if err := o.resolveEnvironment(cmd, layout, settings.Environment, pinned); err != nil {
		return err
	}
	localFleet := fleetQuery && !o.single() && (o.fixedSet != nil || o.profile == nil)
	if resolve, _ := cmd.Flags().GetBool("resolve"); resolve && (pinned || o.read.Offline || localFleet) {
		return &usageError{fmt.Errorf("--resolve 与离线或固定输入冲突")}
	}
	if (!o.noSettings || envFile != "") && !o.read.Offline && !pinned && !localFleet && o.profile == nil {
		if err := o.overlayCredentials(cmd.Context(), cmp.Or(path, layout.ConfigPath()), envFile, getenv); err != nil {
			return &usageError{err}
		}
		getenv = o.deps.Getenv
	}
	return o.applyFileDefaults(cmd, path, settings, getenv)
}

func (o *options) resolveSnapshot(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	if cmd.Flags().Lookup("snapshot") != nil && !o.read.Live && o.file == "" && o.snapshotID == "" && (cmd.Parent() == nil || cmd.Parent().Name() != "hits") {
		o.snapshotID = settings.Snapshot
	}
	if o.snapshotID != "" {
		if o.read.Live || o.file != "" {
			return &usageError{fmt.Errorf("--snapshot 与其他输入冲突")}
		}
		layout.Environ = o.deps.Environ
		set, err := cachecmd.Pinned(cmd.Context(), layout, o.read.Environment, settings.Environment, o.snapshotID)
		if err != nil {
			return &usageError{err}
		}
		if set.Manifest.Kind != "configuration" {
			return &usageError{fmt.Errorf("firemon 需要配置备份快照")}
		}
		o.fixedSet = set

		o.read.Offline = true
	}
	return nil
}

// applyFileDefaults resolves local paths relative to the settings file.
func (o *options) applyFileDefaults(cmd *cobra.Command, path string, settings yamlfile.Settings, getenv func(string) string) error {
	settings.Topology = relativeTo(path, expandHome(settings.Topology))

	o.logSetting = settings.LogSetting
	flags := cmd.Flags()
	inventoryDefault := expandHome(cmp.Or(getenv(envInventory), settings.Topology))
	if !flags.Changed("topology") {
		o.inventoryFile = inventoryDefault
	}
	if isDir(o.inventoryFile) {
		return &usageError{fmt.Errorf("--topology 需要拓扑 YAML，请用 cache import 导入备份目录")}
	}
	o.timezoneExplicit = flags.Changed("timezone")
	if !o.timezoneExplicit {
		o.timezone = cmp.Or(getenv(envTimezone), settings.Timezone)
		// Nothing chosen: the configuration's own time zone, else local.
		o.timezoneDefault = o.timezone == ""
		o.timezone = cmp.Or(o.timezone, "Local")
	}
	if flags.Lookup("timezone") != nil {
		if _, err := time.LoadLocation(o.timezone); err != nil || o.timezone == "" {
			return &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称", o.timezone)}
		}
	}
	o.store = cmp.Or(o.hitsDirectory, defaultStore(getenv))
	return nil
}

func (o *options) resolveEnvironment(cmd *cobra.Command, layout nbootstrap.Env, configured string, pinned bool) error {
	if cmd.Flags().Lookup("environment") != nil {
		list, _ := cmd.Flags().GetBool("list")
		if pinned && o.read.Live {
			return &usageError{fmt.Errorf("--live 与固定输入冲突")}
		}
		namedHits := cmd.Parent() != nil && cmd.Parent().Name() == "hits" && cmd.Flags().Changed("name")
		if !namedHits && !pinned && !list && (!o.noSettings || o.read.Environment != "") {
			layout.Environ = o.deps.Environ
			var err error
			o.profile, err = layout.ReadEnvironment(cmd.Context(), o.read.Environment, configured)
			if err != nil {
				return &usageError{err}
			}
		}
		if o.profile != nil {
			override, _ := cmd.Flags().GetString("env-file")
			o.profile.EnvFile = cmp.Or(override, o.profile.EnvFile)
		}
		if len(o.read.Select) > 0 && o.profile == nil && o.fixedSet == nil {
			return &usageError{fmt.Errorf("--select 需要设备环境")}
		}
		o.forceCollect = cmd.CommandPath() == "firemon collect" && !list && !pinned
		if o.read.Live && o.read.Offline {
			return &usageError{fmt.Errorf("--live 与 --offline 冲突")}
		}
		localFleet := (cmd.Name() == "search" || cmd.Name() == "nat") && o.profile == nil && o.device.host == ""
		if o.read.Live && localFleet {
			return &usageError{fmt.Errorf("--live 需要设备环境或在线设备")}
		}
		if o.read.Offline && !pinned && !localFleet && (o.profile == nil && cmd.Name() != "hits" || o.forceCollect) {
			return &usageError{fmt.Errorf("--offline 需要固定输入或环境查询")}
		}
	}
	return nil
}

// overlayCredentials makes o.deps.Getenv fall back to the .env file beside
// the settings file; the process environment still wins. A missing file is
// fine; one readable by group or others is refused.
func (o *options) overlayCredentials(ctx context.Context, settingsPath, envFile string, getenv func(string) string) error {
	if settingsPath == "" && envFile == "" {
		return nil
	}
	layout := gatework(getenv)
	layout.Environ = o.deps.Environ
	file, err := layout.LoadCredentials(ctx, settingsPath, envFile, o.noSettings)
	if err != nil || len(file) == 0 {
		return err
	}
	o.deps.Environ = file
	o.deps.Getenv = func(name string) string { return cmp.Or(getenv(name), file[name]) }
	return nil
}

// gatework returns firemon's place in the shared layout.
func gatework(getenv func(string) string) nbootstrap.Env {
	home, _ := os.UserHomeDir()
	environ := map[string]string{}
	if getenv != nil {
		environ[envConfig] = getenv(envConfig)
		home = cmp.Or(getenv("HOME"), home)
	}
	return nbootstrap.Env{App: app, Environ: environ, Home: home}
}

// dataDir is a directory under ~/.local/share/gatework/firemon, or
// fallback (relative to the working directory) without a home directory.
func dataDir(getenv func(string) string, name, fallback string) string {
	if root := gatework(getenv).DataDir(); root != "" {
		return filepath.Join(root, name)
	}
	return fallback
}

// relativeTo resolves a relative path against the directory of file.
func relativeTo(file, path string) string {
	if path == "" || file == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(filepath.Dir(file), path)
}

// expandHome expands a leading "~/".
func expandHome(path string) string {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, rest)
}

// localSnapshotInput identifies commands that only use local snapshot files.
func localSnapshotInput(cmd *cobra.Command) bool {
	if cmd.Parent() != nil && cmd.Parent().Name() == "snapshot" {
		return true
	}
	if cmd.Name() == "collect" {
		list, _ := cmd.Flags().GetBool("list")
		return list
	}
	return cmd.Parent() != nil && cmd.Parent().Name() == "hits" && (cmd.Name() == "show" || cmd.Name() == "import")
}
