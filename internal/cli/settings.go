package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/configuration"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
)

// Environment variables that set defaults for the shared flags.
const (
	envConfig = "FIREMON_CONFIG" // settings file

	envInventory = "FIREMON_TOPOLOGY" // --topology
	envTimezone  = "FIREMON_TIMEZONE" // --timezone
)

// app identifies Firemon settings and the tool directory within each environment.
const app = "firemon"

// resolveDefaults binds the operator, command, process and file settings
// before opening an environment or accessing a device. Pinned snapshots
// carry their own parser inputs and never depend on the current service book.
func (o *options) resolveDefaults(cmd *cobra.Command) error {
	if o.noSettings && cmd.Flags().Changed("settings") {
		return &usageError{fmt.Errorf("--settings 与 --no-settings 不能同时使用")}
	}
	if o.deps.Getenv == nil {
		environ := o.deps.Environ
		o.deps.Getenv = func(name string) string { return environ[name] }
	}
	getenv := o.deps.Getenv
	layout := o.deps.layout()
	document, err := layout.ReadSettings(cmd.Context(), o.settings, o.noSettings)
	if err != nil {
		return &usageError{err}
	}
	path := document.Path
	o.settings = path
	settings, err := yamlfile.ParseSettings(document.Body)
	if err != nil {
		return &usageError{err}
	}
	if layout.Managed() {
		if err := o.checkManagedPaths(cmd, layout, settings); err != nil {
			return &usageError{err}
		}
	}
	settings = o.operatorSettings(settings)
	if err := o.selectStorage(cmd, layout, settings.Environment); err != nil {
		return err
	}
	o.applySearchReadDefault(cmd)
	physicalPinned := cmd.Flags().Lookup("snapshot") != nil && (o.snapshotID != "" || settings.Snapshot != "") && !o.cloudInput() && o.file == "" && !o.read.Live
	if o.book != "" && (!physicalPinned || cmd.CommandPath() == "firemon order verify") {
		o.bookInput, err = readServiceBook(cmd.Context(), o.book)
		if err != nil {
			return err
		}
	}
	if !physicalPinned {
		if local, err := o.localCloudDefaults(cmd, path, settings, getenv); local || err != nil {
			return err
		}
	}
	if cmd.Name() == "change" && changeAction(cmd) != "plan" {
		// Resolve credentials only after the execution and target have been checked.
		return o.applyFileDefaults(cmd, path, settings, getenv)
	}
	if cmd.Parent() != nil && (cmd.Parent().Name() == "snapshot" || cmd.Parent().Name() == "cache") {
		return o.resolveArchiveDefaults(cmd, layout, settings)
	}
	if cmd.CommandPath() == "firemon order verify" {
		if err := o.resolveOrderInput(cmd, layout, settings); err != nil {
			return err
		}
		return o.applyFileDefaults(cmd, path, settings, getenv)
	}
	return o.resolveReadDefaults(cmd, layout, settings)
}

func (o *options) resolveArchiveDefaults(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	name := cmp.Or(o.environmentName, o.deps.operatorEnvironment)
	if cmd.Parent().Name() == "snapshot" && name != "" {
		profile, err := layout.StorageProfile(name)
		if err != nil {
			return err
		}
		o.profile = &profile
		return nil
	}
	profile, err := o.readEnvironment(cmd.Context(), layout, settings.Environment)
	if err != nil {
		return err
	}
	o.profile = profile
	if cmd.CommandPath() == "firemon cache import" {
		return o.applyFileDefaults(cmd, o.settings, settings, o.deps.Getenv)
	}
	return nil
}

func (o *options) resolveReadDefaults(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	path, getenv := o.settings, o.deps.Getenv
	if err := o.resolveSnapshot(cmd, layout, settings); err != nil {
		return err
	}
	envFile, _ := cmd.Flags().GetString("env-file")

	pinned := o.file != "" || o.fixedSet != nil || localSnapshotInput(cmd)
	fleetQuery := isFleetLookup(cmd) || cmd.Name() == "usage" || cmd.Name() == "objects"

	if err := o.resolveEnvironment(cmd, layout, settings, pinned); err != nil {
		return err
	}
	localFleet := fleetQuery && !o.single() && (o.fixedSet != nil || o.fleetProfile() == nil)
	if resolve, _ := cmd.Flags().GetBool("resolve"); resolve && (pinned || o.read.Offline || localFleet) {
		return &usageError{fmt.Errorf("--resolve 与离线或固定输入冲突")}
	}
	if (!layout.SkipCredentialDiscovery(o.noSettings) || envFile != "") && !o.read.Offline && !pinned && !localFleet && o.fleetProfile() == nil {
		if err := o.overlayCredentials(cmd.Context(), cmp.Or(path, layout.ConfigPath()), envFile, getenv); err != nil {
			return &usageError{err}
		}
		getenv = o.deps.Getenv
	}
	return o.applyFileDefaults(cmd, path, settings, getenv)
}

func (o *options) selectStorage(cmd *cobra.Command, layout nbootstrap.Env, configured string) error {
	name, selection, _, err := layout.SuiteProfile(cmd.Context(), o.read.Environment, configured)
	if err != nil {
		return &usageError{err}
	}
	if o.deps.operatorEnvironment != "" && name != o.deps.operatorEnvironment {
		return &usageError{errors.New("服务环境与当前配置不一致")}
	}
	if selection != "default" {
		o.environmentName = name
	}
	o.toolDir = layout.ToolDir(name)
	if layout.Managed() {
		o.toolDir = layout.Paths(name).Cache()
	}
	if o.toolDir == "" {
		return &usageError{errors.New("无法解析 Firemon 的环境数据目录，请检查环境名和数据根目录")}
	}
	return nil
}

func (o *options) applyCollectDefaults(cmd *cobra.Command, settings yamlfile.Settings, home string) {
	if !cmd.Flags().Changed("parallel") && settings.Parallel > 0 {
		o.collectParallel = settings.Parallel
	}
	if !cmd.Flags().Changed("output") {
		if layout := o.deps.layout(); layout.Managed() {
			o.collectDir = layout.Paths(o.environmentName).Batches()
			return
		}
		root := nbootstrap.ResolvePath(settings.Snapshots, filepath.Dir(o.settings), home)
		o.collectDir = cmp.Or(root, filepath.Join(o.toolDir, "snapshots"))
	}
}

// The settings snapshot is the planning baseline. Order verification needs an
// explicit post-change set or a local observation from the selected environment.
func (o *options) resolveOrderInput(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	if cmd.Flags().Changed("snapshot") {
		if err := ncli.ValidateSnapshotID(o.snapshotID); err != nil {
			return err
		}
		return o.resolveSnapshot(cmd, layout, settings)
	}
	profile, err := o.readEnvironment(cmd.Context(), layout, settings.Environment)
	o.profile = profile
	return err
}

func (o *options) resolveSnapshot(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	if cmd.Flags().Lookup("snapshot") != nil && !o.read.Live && o.file == "" && o.snapshotID == "" && (cmd.Parent() == nil || cmd.Parent().Name() != "hits") {
		o.snapshotID = settings.Snapshot
	}
	if o.snapshotID != "" {
		if o.read.Live || o.file != "" {
			return &usageError{fmt.Errorf("--snapshot 与其他输入冲突")}
		}

		if err := ncli.ValidateSnapshotID(o.snapshotID); err != nil {
			return err
		}
		env := cmp.Or(o.environmentName, "default")
		profile, err := layout.StorageProfile(env)
		if err != nil {
			return err
		}
		set, err := snapshot.OpenSetAt(cmd.Context(), profile.Storage().Snapshots, o.snapshotID)
		if errors.Is(err, os.ErrNotExist) {
			return &usageError{fmt.Errorf("环境 %s 中找不到固定快照 %s", env, o.snapshotID)}
		}
		if err != nil {
			return err
		}
		if o.deps.operatorEnvironment != "" && !firewallSnapshot(set, o.deps.operatorEnvironment) {
			return ncli.ErrNoData
		}
		if set.Manifest.Kind != "configuration" {
			return &usageError{fmt.Errorf("firemon 需要配置备份快照")}
		}
		pinned, err := configuration.NewArchive(profile).OpenSnapshotSet(cmd.Context(), o.snapshotID)
		if err != nil {
			return err
		}
		o.fixedSet, o.pinned = set, pinned
		o.topology, o.inventoryFile = &pinned.Topology, ""

		o.read.Offline = true
	}
	return nil
}

// applyFileDefaults resolves local paths relative to the settings file.
func (o *options) applyFileDefaults(cmd *cobra.Command, path string, settings yamlfile.Settings, getenv func(string) string) error {
	if o.pinned != nil {
		if cmd.Flags().Changed("timezone") {
			if _, err := time.LoadLocation(o.timezone); err != nil || o.timezone == "" {
				return &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称", o.timezone)}
			}
		}
		o.topology = &o.pinned.Topology
		o.inventoryFile = ""
		o.store = o.hitsRoot()
		// A pinned member carries its effective book and schedule location.
		o.timezoneExplicit = cmd.Flags().Changed("timezone")
		if !o.timezoneExplicit {
			o.timezone = "UTC"
		}
		o.timezoneDefault = false
		return nil
	}
	home := o.deps.layout().Home
	settings.Topology = nbootstrap.ResolvePath(settings.Topology, filepath.Dir(path), home)

	o.logSetting = settings.LogSetting
	flags := cmd.Flags()
	inventoryDefault := nbootstrap.ResolvePath(cmp.Or(getenv(envInventory), settings.Topology), "", home)
	o.inlineTopology = settings.HasTopology() && !flags.Changed("topology") && getenv(envInventory) == ""
	if o.inlineTopology {
		o.inventoryFile, o.topology = path, &settings.File
	} else if !flags.Changed("topology") {
		o.inventoryFile = inventoryDefault
	}
	if isDir(o.inventoryFile) {
		return &usageError{fmt.Errorf("--topology 需要拓扑 YAML，请用 cache --import 导入备份目录")}
	}
	o.timezoneExplicit = flags.Changed("timezone")
	if !o.timezoneExplicit {
		o.timezone = cmp.Or(getenv(envTimezone), settings.Timezone)
		// A declared device time zone takes precedence over the UTC fallback.
		o.timezoneDefault = o.timezone == ""
		o.timezone = cmp.Or(o.timezone, "UTC")
	}
	if flags.Lookup("timezone") != nil {
		if _, err := time.LoadLocation(o.timezone); err != nil || o.timezone == "" {
			return &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称", o.timezone)}
		}
	}
	o.store = o.hitsRoot()
	return nil
}

func (o *options) resolveEnvironment(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings, pinned bool) error {
	if cmd.Flags().Lookup("environment") == nil {
		return nil
	}
	list, _ := cmd.Flags().GetBool("list")
	if pinned && o.read.Live {
		return &usageError{fmt.Errorf("--live 与固定输入冲突")}
	}
	namedHits := cmd.Parent() != nil && cmd.Parent().Name() == "hits" && cmd.Flags().Changed("name")
	if !namedHits && !pinned && !list && (layout.Managed() || !o.noSettings || o.read.Environment != "") {
		if err := o.readProfile(cmd, layout, settings); err != nil {
			return err
		}
	}
	if profile := o.fleetProfile(); profile != nil {
		override, _ := cmd.Flags().GetString("env-file")
		profile.EnvFile = cmp.Or(override, profile.EnvFile)
	}
	if o.read.Live && o.read.Offline {
		return &usageError{fmt.Errorf("--live 与 --offline 冲突")}
	}
	if cmd.CommandPath() == "firemon collect" {
		o.applyCollectDefaults(cmd, settings, layout.Home)
		return o.validateCollectEnvironment(cmd, layout.ConfigDir())
	}
	if (len(o.read.Select) > 0 || len(o.read.Exclude) > 0) && o.fleetProfile() == nil && o.fixedSet == nil {
		if !o.canLookupArchive(cmd) {
			return &usageError{fmt.Errorf("--select/--exclude 需要设备环境或固定快照")}
		}
		if _, _, err := o.firewallSelection(); err != nil {
			return err
		}
	}
	localFleet := (isFleetLookup(cmd) || cmd.Name() == "objects") && o.fleetProfile() == nil && o.device.host == ""
	if o.read.Live && localFleet {
		return &usageError{fmt.Errorf("--live 需要设备环境或在线设备")}
	}
	vendorServices := cmd.Name() == "predefined-service" && o.vendor != ""
	if o.read.Offline && !pinned && !localFleet && o.fleetProfile() == nil && cmd.Name() != "hits" && !vendorServices {
		return &usageError{fmt.Errorf("--offline 需要固定输入或环境查询")}
	}
	return nil
}

func (o *options) readProfile(cmd *cobra.Command, layout nbootstrap.Env, settings yamlfile.Settings) error {
	var err error
	o.profile, err = o.readEnvironment(cmd.Context(), layout, settings.Environment)
	o.profile = o.profile.WithModuleParallel("firemon", settings.Parallel)
	if err != nil {
		return &usageError{err}
	}
	if o.deps.operatorEnvironment != "" || o.profile != nil || o.noSettings || o.single() || (cmd.CommandPath() != "firemon collect" && cmd.Name() != "objects" && !isFleetLookup(cmd)) {
		return nil
	}
	if err := o.applyFileDefaults(cmd, o.settings, settings, o.deps.Getenv); err != nil {
		return err
	}
	if layout.Managed() {
		return nil
	}
	return o.discoverFleetEnvironment(cmd, layout)
}

func (o *options) discoverFleetEnvironment(cmd *cobra.Command, layout nbootstrap.Env) error {
	if o.inventoryFile != "" {
		p, err := bootstrap.TopologyEnvironment(cmd.Context(), layout)
		if err != nil {
			return &usageError{err}
		}
		if p.Inventory != "" {
			o.topologyProfile = &p
			return nil
		}
	}
	profile, err := bootstrap.SoleDeviceEnvironment(cmd.Context(), layout)
	if err != nil {
		return &usageError{err}
	}
	if profile != nil {
		o.profile, o.environmentName, o.toolDir = profile, profile.Name, layout.ToolDir(profile.Name)
	}
	return nil
}

func (o *options) fleetProfile() *nbootstrap.Environment {
	return cmp.Or(o.profile, o.topologyProfile)
}

// overlayCredentials makes o.deps.Getenv fall back to the .env file beside
// the settings file; the process environment still wins. A missing file is
// fine; one readable by group or others is refused.
func (o *options) overlayCredentials(ctx context.Context, settingsPath, envFile string, getenv func(string) string) error {
	if settingsPath == "" && envFile == "" {
		return nil
	}
	layout := o.deps.layout()
	file, err := layout.LoadCredentials(ctx, settingsPath, envFile, layout.SkipCredentialDiscovery(o.noSettings))
	if err != nil || len(file) == 0 {
		return err
	}
	o.deps.Environ = file
	if _, pinned := nbootstrap.PinnedCredentials(ctx); pinned {
		// Preserve deployment layout and select all connection credentials from the pinned file.
		for _, key := range []string{"HOME", "GATEWORK_HOME", "GATEWORK_MODULE", "GATEWORK_ENVIRONMENT", "GATEWORK_CONFIG_HOME", "GATEWORK_DATA_HOME", "GATEWORK_LEASES_DIR", "GATEWORK_COLLECTIONS_DIR", envConfig} {
			if v := getenv(key); v != "" {
				file[key] = v
			}
		}
		o.deps.Getenv = func(name string) string { return file[name] }
	} else {
		o.deps.Getenv = func(name string) string { return cmp.Or(getenv(name), file[name]) }
	}
	return nil
}

// layout includes the injected roots and the process environment used by online reads.
func (d *Deps) layout() nbootstrap.Env {
	home, _ := os.UserHomeDir()
	environ := maps.Clone(d.Environ)
	home = cmp.Or(environ["HOME"], home)
	if d.Getenv != nil {
		home = cmp.Or(d.Getenv("HOME"), home)
		if environ == nil {
			environ = map[string]string{}
		}
		for _, key := range []string{envConfig, "GATEWORK_HOME", "GATEWORK_MODULE", "GATEWORK_ENVIRONMENT", "GATEWORK_CONFIG_HOME", "GATEWORK_DATA_HOME", "GATEWORK_LEASES_DIR", "GATEWORK_COLLECTIONS_DIR"} {
			if value := d.Getenv(key); value != "" {
				environ[key] = value
			}
		}
	}
	return nbootstrap.Env{App: app, Environ: environ, Home: home}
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
