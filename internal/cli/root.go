package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"

	"github.com/gatework/firemon/adapter/yamlfile"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"

	"github.com/gatework/netops/term"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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
	o := &options{deps: &deps}
	root := o.root(ctx)
	ncli.Configure(root)
	root.SetArgs(args)
	root.SetIn(deps.Stdin)
	root.SetOut(deps.Stdout)
	root.SetErr(deps.Stderr)
	cmd, err := root.ExecuteC()
	if o.readErr != nil && (err == nil || errors.Is(err, errNotAllowed) || errors.Is(err, errUndecided)) {
		err = o.readErr
	}
	if read, ok := errors.AsType[*evidenceReadError](err); ok {
		jsonOutput, _ := cmd.Flags().GetBool("json")
		format, _ := cmd.Flags().GetString("format")
		dump, _ := cmd.Flags().GetBool("dump")
		if jsonOutput || format == "json" || dump {
			err = errors.Join(err, ncli.WriteCommandResult(cmd, nil, read.freshness))
		}
	}
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, errNotAllowed):
		return ExitNotAllowed
	case errors.Is(err, errUndecided):
		return ExitUndecided
	default:
		raw := err.Error()
		msg := localizeError(err)
		if !strings.HasPrefix(msg, "firemon") {
			msg = "firemon: " + msg
		}
		fmt.Fprintln(deps.Stderr, msg)
		if errors.Is(err, context.Canceled) && ctx.Err() == context.Canceled {
			return term.ExitInterrupted
		}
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
	readErr      error
	profile      *nbootstrap.Environment
	evidence     *readEvidence
	forceCollect bool
	fixedFleet   bool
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
	timezoneDefault bool
	// logSetting is the log forwarding profile of new rules (settings file).
	logSetting string
	device     deviceFlags
	json       bool
}

func (o *options) root(ctx context.Context) *cobra.Command {
	deps := o.deps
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
	root.AddCommand(settings.Command(gatework(deps.Getenv), settings.Schema[yamlfile.Settings]))
	root.AddCommand(newCacheCmd(o), newCheckCmd(o), newNATCmd(o), newBlockCmd(o), newDeployCmd(o), newCollectCmd(o), newSnapshotCmd(o), newHitsCmd(o), newConvergeCmd(o), newHealthCmd(o), newZonesCmd(o), newAuditCmd(o), newMigrateCmd(o), newParseCmd(o), newServicesCmd(o), newUsageCmd(o)) //nolint:contextcheck // cobra hands the context to RunE through cmd.Context()
	groupCommands(root)
	return root
}

// platform resolves the vendor and time zone flags.
func (o *options) platform() (bootstrap.Platform, error) {
	name := o.vendor
	if name == "" && !o.single() {
		return bootstrap.Platform{}, &usageError{errors.New("该命令一次处理一台防火墙：请用 --snapshot-name 快照名、--config 配置文件或 --host 设备地址指定（已保存的快照见 firemon collect --list）")}
	}
	if o.file != "" {
		if _, err := os.Stat(o.file); err != nil {
			return bootstrap.Platform{}, &usageError{err} // say the file is missing, not that its vendor is unknown
		}
	}
	if name == "" && o.file != "" {
		name = detectVendor(o.file) // a configuration says which vendor wrote it
	}
	v, err := vendor("--vendor", name)
	if err != nil {
		return bootstrap.Platform{}, err
	}
	if o.timezoneDefault && o.file != "" {
		if tz := deviceTimezone(o.file); tz != "" {
			o.timezone = tz
		}
	}
	loc, err := time.LoadLocation(o.timezone)
	if err != nil {
		return bootstrap.Platform{}, &usageError{fmt.Errorf("--timezone %q 不是有效的时区：请用 IANA 名称，例如 Asia/Shanghai", o.timezone)}
	}
	book, err := o.serviceBook()
	if err != nil {
		return bootstrap.Platform{}, err
	}
	return bootstrap.Lookup(v, loc, book)
}

// load reads the configuration from --config, --snapshot-name or the device.
func (o *options) load(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	if o.profile != nil && o.snapshot == "" && o.file == "" {
		return o.loadEnvironment(ctx)
	}
	if o.snapshot != "" {
		return o.loadSnapshot(ctx)
	}
	p, err := o.platform()
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	src := workflow.Source{Platform: p, File: o.file}
	if o.file == "" {
		if o.read.Offline || o.fixedFleet {
			return workflow.Loaded{}, p, &usageError{errors.New("需要本地配置文件或具名快照，不能连接设备")}
		}
		client, err := o.device.client(p, o.deps)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
		src.Device = client
	}
	loaded, err := workflow.Load(ctx, src)
	if err == nil {
		row := &readEvidence{Device: loaded.Config.Hostname, Source: cache.SourceStored}
		row.Cached = o.file != ""
		row.Digest = evidence.DigestString(loaded.Raw)
		if o.file == "" {
			row.Source, row.RecordedAt = cache.SourceCollected, o.deps.Now().UTC()
		}
		o.evidence = row
	}
	return loaded, p, err
}
