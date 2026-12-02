package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"

	"github.com/gatework/firemon/adapter/yamlfile"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"

	"github.com/gatework/netops/term"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

// Deps are the process resources the commands use.
type Deps struct {
	Interactive bool
	Environ     map[string]string
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	Getenv      func(string) string
	Now         func() time.Time
}

// Exit codes.
const (
	ExitOK    = term.ExitOK
	ExitError = term.ExitError
	ExitUsage = term.ExitUsage
	// ExitNotAllowed reports traffic that is not (fully) allowed; search
	// returns it when every firewall that needs a change has a verified
	// one, ready to deploy.
	ExitNotAllowed = term.ExitFindings
	// ExitUndecided reports a result that needs a person: rules that
	// cannot be evaluated offline, a NAT publication that would take over
	// another server's address, or a change that failed verification.
	ExitUndecided = 4
)

var (
	// errNotAllowed makes Run return ExitNotAllowed after printing the result.
	errNotAllowed = errors.New("not allowed")
	// errUndecided makes Run return ExitUndecided after printing the result.
	errUndecided = errors.New("needs confirmation")
)

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string, deps Deps) int {
	stdout := ncli.CheckedWriter(deps.Stdout)
	deps.Stdout = stdout
	root := newRoot(ctx, &deps)
	ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(deps.Stdin)
	root.SetOut(deps.Stdout)
	root.SetErr(deps.Stderr)
	cmd, err := root.ExecuteC()
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		fmt.Fprintln(deps.Stderr, "firemon: 操作已取消")
		return term.ExitInterrupted
	case stdout.Err() != nil:
		fmt.Fprintln(deps.Stderr, "firemon: 写入标准输出失败：", stdout.Err())
		return ExitError
	case err == nil:
		return ExitOK
	case errors.Is(err, errNotAllowed):
		return ExitNotAllowed
	case errors.Is(err, errUndecided):
		return ExitUndecided
	default:
		raw := err.Error()
		msg := localizeError(err)
		if cmd != nil && cmd.Name() == "help" && errors.Is(err, ncli.ErrUsage) {
			msg += "（用 firemon --help 查看可用命令）"
		}
		if !strings.HasPrefix(msg, "firemon") {
			msg = "firemon: " + msg
		}
		fmt.Fprintln(deps.Stderr, msg)
		if _, ok := errors.AsType[*usageError](err); ok || errors.Is(err, ncli.ErrUsage) || errors.Is(err, nbootstrap.ErrConfig) || strings.HasPrefix(raw, "unknown command ") {
			return ExitUsage
		}
		return ExitError
	}
}

// usageArgs marks positional argument errors at the validation boundary.
func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd, args); err != nil {
			return &usageError{err}
		}
		return nil
	}
}

// usageError marks invalid flags or arguments.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

// options are the flags shared by every command.
type options struct {
	read         ncli.ReadOptions
	profile      *nbootstrap.Environment
	evidence     *readEvidence
	forceCollect bool
	settings     string
	noSettings   bool
	deps         *Deps
	vendor       string
	file         string
	snapshot     string
	store        string
	book         string
	// inventoryFile holds the operator inventory.
	inventoryFile string
	backupDir     string
	timezone      string

	// timezoneDefault reports no time zone chosen by flag, environment or
	// settings: a configuration that names its own is read in it.
	timezoneDefault  bool
	timezoneExplicit bool
	// logSetting is the log forwarding profile of new rules (settings file).
	logSetting string
	device     deviceFlags
	json       bool
}

func newRoot(ctx context.Context, deps *Deps) *cobra.Command {
	o := &options{deps: deps}
	root := &cobra.Command{
		Use:           "firemon",
		Short:         "防火墙策略查询、设计、收敛、迁移与下发（山石 StoneOS、Palo Alto PAN-OS）",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.Version = ncli.Version()
	root.Flags().Bool("version", false, "显示版本")
	root.SetVersionTemplate("firemon {{.Version}}\n")
	root.SetGlobalNormalizationFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "store":
			name = "snapshot-store"
		case "snapshot":
			name = "snapshot-name"
		}
		return pflag.NormalizedName(name)
	})
	f := root.PersistentFlags()
	f.StringVar(&o.settings, "settings", "", "工具运行设置 YAML 文件")
	f.BoolVar(&o.noSettings, "no-settings", false, "跳过自动发现的设置与凭据文件")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	f.StringVar(&o.vendor, "vendor", "", "设备厂商：hillstone 或 paloalto")
	f.StringVar(&o.file, "config", "", "运行配置文件（代替登录设备读取）")
	f.StringVar(&o.inventoryFile, "inventory", "", "设备清单 YAML：防火墙、HA 集群与受保护网段；配置备份目录请用 --backup-dir")
	f.StringVar(&o.backupDir, "backup-dir", "", "配置备份目录（<名称>-<IP>.txt），可配合 --inventory 清单提供拓扑")
	f.StringVar(&o.snapshot, "snapshot-name", "", "已保存的设备快照名称（collect --list）")
	f.StringVar(&o.store, "snapshot-store", "", "存放具名配置快照的目录")
	f.StringVar(&o.book, "predefined-service", "", "设备上实际的预定义服务表（JSON），覆盖厂商默认值（见 predefined-service 命令）")
	f.StringVar(&o.timezone, "timezone", "", "设备时区，用于时间计划，IANA 名称（默认取 $FIREMON_TIMEZONE、配置文件或本机时区）")
	f.BoolVar(&o.json, "json", false, "输出 JSON")
	o.device.register(root)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &usageError{err} })
	//nolint:contextcheck // cobra hands the command context to resolveDefaults through cmd.Context()
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Parent() == root && (cmd.Name() == "help" || cmd.Name() == "completion") {
			return nil
		}
		return o.resolveDefaults(cmd)
	}
	root.SetContext(ctx)
	root.AddCommand(settings.Command(gatework(deps.Getenv), func(body []byte) error {
		_, err := yamlfile.ParseSettings(body)
		return err
	}))
	root.AddCommand(newCacheCmd(o), newCheckCmd(o), newNATCmd(o), newBlockCmd(o), newDeployCmd(o), newCollectCmd(o), newSnapshotCmd(o), newHitsCmd(o), newConvergeCmd(o), newHealthCmd(o), newZonesCmd(o), newAuditCmd(o), newMigrateCmd(o), newParseCmd(o), newServicesCmd(o), newUsageCmd(o)) //nolint:contextcheck // cobra hands the context to RunE through cmd.Context()
	groupCommands(root)
	return root
}

// platform resolves the vendor and time zone flags.
func (o *options) platform() (bootstrap.Platform, error) {
	p, _, err := o.sourcePlatform()
	return p, err
}

func (o *options) sourcePlatform() (bootstrap.Platform, string, error) {
	name := o.vendor
	if name == "" && !o.single() {
		return bootstrap.Platform{}, "", &usageError{errors.New("该命令一次处理一台防火墙：请用 --snapshot-name 快照名、--config 配置文件或 --host 设备地址指定（已保存的快照见 firemon collect --list）")}
	}
	var cfg backupConfig
	if o.file != "" {
		var err error
		if cfg, err = readBackup(o.file); err != nil {
			return bootstrap.Platform{}, "", &usageError{err}
		}
		if name == "" && cfg.vendor.Valid() {
			name = cfg.vendor.String()
		}
	}
	v, err := vendor("--vendor", name)
	if err != nil {
		return bootstrap.Platform{}, "", err
	}
	if cfg.vendor.Valid() && v != cfg.vendor {
		return bootstrap.Platform{}, "", &usageError{fmt.Errorf("--vendor %s 与配置中识别出的厂商 %s 不一致", v, cfg.vendor)}
	}
	book, err := o.serviceBook()
	if err != nil {
		return bootstrap.Platform{}, "", err
	}
	o.timezone = o.effectiveZone(cfg.zone)
	p, err := platformFor(v, o.timezone, book)
	return p, cfg.text, err
}

func (o *options) effectiveZone(deviceZone string) string {
	if o.timezoneDefault && deviceZone != "" {
		return deviceZone
	}
	return o.timezone
}

func platformFor(v firemon.Vendor, zone string, book firemon.ServiceBook) (bootstrap.Platform, error) {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return bootstrap.Platform{}, &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称，例如 Asia/Shanghai", zone)}
	}
	return bootstrap.Lookup(v, loc, book)
}

// observationParser applies the live configuration's own zone unless the
// operator selected one. The same parser handles prechecks and readbacks.
// A counter reader can use the selected platform for timestamps in its reply.
func (o *options) observationParser(base bootstrap.Platform, selected func(bootstrap.Platform)) func(string) (*firemon.Config, error) {
	if !o.timezoneDefault {
		return base.Parse
	}
	return func(raw string) (*firemon.Config, error) {
		p := base
		if _, zone := bootstrap.IdentifyConfig(raw); zone != "" {
			var err error
			p, err = platformFor(base.Vendor, zone, base.Services)
			if err != nil {
				return nil, err
			}
		}
		if selected != nil {
			selected(p)
		}
		return p.Parse(raw)
	}
}

func (o *options) parseObservation(src workflow.Source, raw string) (workflow.Loaded, bootstrap.Platform, error) {
	base := src.Platform
	current := base
	src.Platform.Parse = o.observationParser(base, func(p bootstrap.Platform) { current = p })
	loaded, err := src.Parse(raw)
	if err == nil {
		o.timezone = loaded.Config.TimeZone
		// Later reads can observe a changed or removed zone declaration.
		current.Parse = o.observationParser(base, nil)
	}
	return loaded, current, err
}

// load reads the configuration from --config, --snapshot-name or the device.
func (o *options) load(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	if o.profile != nil && o.snapshot == "" && o.file == "" {
		return o.loadEnvironment(ctx)
	}
	if o.snapshot != "" {
		return o.loadSnapshot(ctx)
	}
	p, raw, err := o.sourcePlatform()
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	src := workflow.Source{Platform: p, File: o.file, Host: o.device.host, Now: o.deps.Now}
	if o.file == "" {
		client, err := o.device.client(p, o.deps)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
		raw, err = client.RunningConfig(ctx)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
		return o.parseObservation(src, raw)
	}
	loaded, err := src.Parse(raw)
	return loaded, p, err
}
