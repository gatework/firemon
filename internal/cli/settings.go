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

	"github.com/gatework/firemon/adapter/yamlfile"
)

// Environment variables that set defaults for the shared flags.
const (
	envConfig    = "FIREMON_CONFIG"    // settings file
	envStore     = "FIREMON_STORE"     // --snapshot-store
	envInventory = "FIREMON_INVENTORY" // --inventory
	envTimezone  = "FIREMON_TIMEZONE"  // --timezone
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
	flags := cmd.Flags()
	if o.single() && (o.backupDir != "" || flags.Changed("inventory") && isDir(o.inventoryFile)) {
		return &usageError{fmt.Errorf("单台来源（--config、--snapshot-name 或 --host）与备份目录（--backup-dir 或 --inventory 目录）不能同时使用")}
	}
	if o.noSettings && flags.Changed("settings") {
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
	envFile, _ := cmd.Flags().GetString("env-file")
	pinned := o.file != "" || o.snapshot != "" || o.backupDir != "" || isDir(o.inventoryFile) || localSnapshotInput(cmd)
	if err := o.resolveEnvironment(cmd, layout, settings.Environment, pinned); err != nil {
		return err
	}
	if cmd.Parent() != nil && cmd.Parent().Name() == "cache" {
		if pinned {
			return &usageError{fmt.Errorf("环境缓存操作与固定配置或快照输入冲突")}
		}
		return nil
	}
	if (!o.noSettings || envFile != "") && !o.read.Offline && !pinned && o.profile == nil {
		if err := o.overlayCredentials(cmd.Context(), cmp.Or(path, layout.ConfigPath()), envFile, getenv); err != nil {
			return &usageError{err}
		}
		getenv = o.deps.Getenv
	}
	// Relative paths in the settings file are relative to it, as in every
	// gatework tool.
	settings.Inventory = relativeTo(path, expandHome(settings.Inventory))
	settings.Store = relativeTo(path, expandHome(settings.Store))
	o.logSetting = settings.LogSetting
	if err := o.resolveInventory(cmd, expandHome(cmp.Or(getenv(envInventory), settings.Inventory))); err != nil {
		return err
	}
	o.timezoneExplicit = flags.Changed("timezone")
	if !o.timezoneExplicit {
		o.timezone = cmp.Or(getenv(envTimezone), settings.Timezone)
		// Nothing chosen: the configuration's own time zone, else local.
		o.timezoneDefault = o.timezone == ""
		o.timezone = cmp.Or(o.timezone, "Local")
	}
	if _, err := time.LoadLocation(o.timezone); err != nil || o.timezone == "" {
		return &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称，例如 Asia/Shanghai", o.timezone)}
	}
	if !flags.Changed("snapshot-store") {
		o.store = cmp.Or(expandHome(getenv(envStore)), o.inventoryStore(), expandHome(settings.Store), defaultStore(getenv))
	}
	return nil
}

// resolveInventory accepts either an inventory file or the older backup directory input.
func (o *options) resolveInventory(cmd *cobra.Command, inventoryDefault string) error {
	flags := cmd.Flags()
	if !flags.Changed("inventory") {
		o.inventoryFile = inventoryDefault
	}
	// Older invocations supplied the backup directory as the inventory.
	if isDir(o.inventoryFile) {
		if o.backupDir != "" && o.backupDir != o.inventoryFile && flags.Changed("inventory") {
			return &usageError{fmt.Errorf("--inventory 需要设备清单 YAML；备份目录已由 --backup-dir 指定")}
		}
		if o.backupDir == "" {
			o.backupDir = o.inventoryFile
		}
		o.inventoryFile = ""
		if flags.Changed("inventory") && !isDir(inventoryDefault) {
			o.inventoryFile = inventoryDefault
		}
	}
	return nil
}

func (o *options) resolveEnvironment(cmd *cobra.Command, layout nbootstrap.Env, configured string, pinned bool) error {
	if cmd.Flags().Lookup("environment") != nil {
		list, _ := cmd.Flags().GetBool("list")
		if pinned && o.read.Live {
			return &usageError{fmt.Errorf("--live 与固定输入冲突")}
		}
		namedHits := cmd.Name() == "hits" && cmd.Flags().Changed("name")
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
		if len(o.read.Select) > 0 && o.profile == nil {
			return &usageError{fmt.Errorf("--select 需要设备环境")}
		}
		o.forceCollect = cmd.Name() == "collect" && !list && !pinned
		if o.read.Offline && !pinned && (o.profile == nil && cmd.Name() != "hits" || o.forceCollect) {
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

// inventoryStore is the store the inventory file names, relative to it.
func (o *options) inventoryStore() string {
	if o.inventoryFile == "" {
		return ""
	}
	f, err := yamlfile.Load(o.inventoryFile)
	if err != nil || f.Store == "" {
		return "" // the command reports a bad inventory when it reads it
	}
	store := expandHome(f.Store)
	if filepath.IsAbs(store) {
		return store
	}
	return filepath.Join(filepath.Dir(o.inventoryFile), store)
}

// gatework returns firemon's place in the shared layout.
func gatework(getenv func(string) string) nbootstrap.Env {
	home, _ := os.UserHomeDir()
	environ := map[string]string{}
	if getenv != nil {
		environ[envConfig] = getenv(envConfig)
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
	if cmd.Name() != "hits" {
		return false
	}
	show, _ := cmd.Flags().GetBool("show")
	file, _ := cmd.Flags().GetString("file")
	name, _ := cmd.Flags().GetString("name")
	host, _ := cmd.Flags().GetString("host")
	live, _ := cmd.Flags().GetBool("live")
	command, _ := cmd.Flags().GetString("command")
	return show || file != "" || (name != "" && host == "" && !live && command == "")
}
