package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	if o.file != "" && o.snapshot != "" {
		return &usageError{errors.New("请在 --config 配置文件与 --snapshot-name 已保存快照之间选择一个配置来源")}
	}
	if o.single() && (o.backupDir != "" || flags.Changed("inventory")) {
		return &usageError{errors.New("请在单台配置来源（--config、--snapshot-name 或 --host）与清单范围（--backup-dir、--inventory）之间选择一种")}
	}
	if o.noSettings && flags.Changed("settings") {
		return &usageError{errors.New("--settings 与 --no-settings 不能同时使用")}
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
	fleetQuery := cmd.Name() == "search" || cmd.Name() == "usage" || cmd.Name() == "nat"
	configuredEnv := cmp.Or(getenv("GATEWORK_ENVIRONMENT"), settings.Environment)
	pinned := o.fixedReadSource(cmd, settings, configuredEnv, fleetQuery)
	if err := o.resolveEnvironment(cmd, layout, configuredEnv, pinned, fleetQuery); err != nil {
		return err
	}
	localFleet := fleetQuery && !o.single()
	if resolve, _ := flags.GetBool("resolve"); resolve && (o.read.Offline || pinned || localFleet) {
		return &usageError{errors.New("--resolve 需要在线设备或环境查询；固定配置、快照与离线查询不执行 DNS 解析")}
	}
	if flags.Lookup("env-file") != nil && (!o.noSettings || o.envFile != "") && !o.read.Offline && !pinned && !localFleet && o.profile == nil {
		if err := o.overlayCredentials(cmd.Context(), cmp.Or(path, layout.ConfigPath()), getenv); err != nil {
			return &usageError{err}
		}
		getenv = o.deps.Getenv
	}
	return o.applyFileDefaults(cmd, path, settings, getenv)
}

// fixedReadSource keeps explicitly selected archives and the configured firewall
// fleet independent of the shared runtime's optional default environment.
func (o *options) fixedReadSource(cmd *cobra.Command, settings yamlfile.Settings, configuredEnv string, fleetQuery bool) bool {
	flags := cmd.Flags()
	pinned := o.file != "" || o.snapshot != "" || o.backupDir != "" || flags.Changed("inventory")
	if cmd.Parent() != nil && (cmd.Parent().Name() == "snapshot" || cmd.Parent().Name() == "hits" && cmd.Name() != "collect") {
		pinned = true
	}

	if fleetQuery && o.device.host == "" && o.read.Environment == "" && len(o.read.Select) == 0 {
		pinned = pinned || flags.Changed("snapshot-store") || (configuredEnv == "" && !o.read.Live && cmp.Or(o.deps.Getenv(envInventory), settings.Inventory) != "")
	}
	return pinned
}

func (o *options) applyFileDefaults(cmd *cobra.Command, path string, settings yamlfile.Settings, getenv func(string) string) error {
	flags := cmd.Flags()
	// Relative paths in the settings file are relative to it, as in every
	// gatework tool.
	settings.Inventory = relativeTo(path, expandHome(settings.Inventory))
	settings.Store = relativeTo(path, expandHome(settings.Store))
	o.logSetting = settings.LogSetting
	if !flags.Changed("inventory") {
		o.inventoryFile = expandHome(cmp.Or(getenv(envInventory), settings.Inventory))
	}
	if flags.Lookup("inventory") != nil && !o.single() && isDir(o.inventoryFile) {
		return &usageError{errors.New("设备清单必须是 YAML 文件；读取配置备份目录请用 --backup-dir 目录")}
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

// resolveEnvironment selects a shared cache only for commands that read observations.
func (o *options) resolveEnvironment(cmd *cobra.Command, layout nbootstrap.Env, configured string, pinned, fleetQuery bool) error {
	if cmd.Flags().Lookup("environment") == nil {
		return nil
	}
	if o.read.Live && (pinned || o.read.Offline) {
		return &usageError{errors.New("--live 与固定输入或 --offline 冲突")}
	}
	directHits := cmd.Parent() != nil && cmd.Parent().Name() == "hits" && cmd.Flags().Changed("name")
	if !directHits && !pinned && (!o.noSettings || o.read.Environment != "") {
		layout.Environ = o.deps.Environ
		var err error
		o.profile, err = layout.ReadEnvironment(cmd.Context(), o.read.Environment, configured)
		if err != nil {
			return &usageError{err}
		}
	}
	if o.profile != nil {
		o.profile.EnvFile = cmp.Or(o.envFile, o.profile.EnvFile)
		flags := cmd.Flags()
		if flags.Changed("ssh-user") {
			return &usageError{errors.New("环境设备使用凭据文件中的账号，请设置 NC_DEVICE_USERNAME 或平台专用账号")}
		}
		if flags.Changed("known-hosts") {
			o.profile.SSH.KnownHosts = o.device.knownHosts
		}
		if flags.Changed("port") {
			o.profile.SSH.Port = o.device.port
		}
		if flags.Changed("command-timeout") {
			o.profile.SSH.CommandTimeout = o.device.timeout
		}
	}
	if len(o.read.Select) > 0 && o.profile == nil {
		return &usageError{errors.New("--select 需要指定设备环境")}
	}
	o.forceCollect = cmd.Name() == "collect" && cmd.Parent() == cmd.Root()
	localFleet := fleetQuery && !o.single()
	if o.read.Live && localFleet {
		return &usageError{errors.New("--live 需要设备环境或在线设备")}
	}
	if o.read.Offline && (o.forceCollect || !pinned && !localFleet && o.profile == nil) {
		return &usageError{errors.New("--offline 需要固定输入或环境缓存")}
	}
	return nil
}

// overlayCredentials makes o.deps.Getenv fall back to the .env file beside
// the settings file; the process environment still wins. A missing file is
// fine; one readable by group or others is refused.
func (o *options) overlayCredentials(ctx context.Context, settingsPath string, getenv func(string) string) error {
	if settingsPath == "" && o.envFile == "" {
		return nil
	}
	layout := gatework(getenv)
	layout.Environ = o.deps.Environ
	file, err := layout.LoadCredentials(ctx, settingsPath, o.envFile, o.noSettings)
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

// configureSettings preserves the settings commands' ability to repair an
// invalid settings file, while using the same output selection as reports.
func configureSettings(group *cobra.Command, o *options) {
	group.Args = groupArgs
	group.Short = "查看、校验或安装本地工具设置"
	group.Long = "检查当前设置来源，校验 YAML 文件，或将设置文件安装到默认位置。仅操作本地文件。"
	group.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if o.noSettings && cmd.Flags().Changed("settings") {
			return &usageError{errors.New("--settings 与 --no-settings 不能同时使用")}
		}
		if err := o.resolveFormat(cmd); err != nil {
			return err
		}
		if err := cmd.Flags().Set("json", strconv.FormatBool(o.json)); err != nil {
			return &usageError{err}
		}
		return nil
	}
	for _, sub := range group.Commands() {
		sub.Args = usageArgs(sub.Args)
		switch sub.Name() {
		case "show":
			sub.Long = "查看本次采用的设置文件路径及来源。"
		case "validate":
			sub.Use = "validate [设置文件]"
			sub.Long = "检查设置文件是否可读，以及 YAML 字段和类型是否有效。省略文件时检查当前设置。"
		case "import":
			sub.Use = "import 设置文件"
			sub.Long = "校验源文件并在用户默认设置位置创建指向它的链接。--dry-run 仅显示目标位置，--replace 替换已有设置。"
		}
	}
}
