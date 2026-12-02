package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	nbootstrap "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/cli/settings"

	"github.com/gatework/netops/term"

	"github.com/spf13/cobra"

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
	o := &options{deps: &deps}
	root := o.root(ctx)
	root.SetArgs(args)
	root.SetIn(deps.Stdin)
	root.SetOut(deps.Stdout)
	root.SetErr(deps.Stderr)
	cmd, err := root.ExecuteC()
	if o.readErr != nil && (err == nil || errors.Is(err, errNotAllowed) || errors.Is(err, errUndecided)) {
		err = o.readErr
	}
	dump, _ := cmd.Flags().GetBool("dump")
	if read, ok := errors.AsType[*evidenceReadError](err); ok && (o.json || dump) {
		err = errors.Join(err, ncli.WriteCommandResult(cmd, nil, read.freshness))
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
		if errors.Is(err, bootstrap.ErrMultipleVirtualSystems) || errors.Is(err, bootstrap.ErrChangeVirtualSystem) {
			return ExitUndecided
		}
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
	profile      *nbootstrap.Environment
	evidence     *readEvidence
	readErr      error
	envFile      string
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
	format     string
	json       bool
}

func (o *options) root(ctx context.Context) *cobra.Command {
	root := &cobra.Command{
		Use:           "firemon",
		Short:         "核查防火墙访问、审阅策略变更并验证执行结果",
		Long:          "用 StoneOS 或 PAN-OS 配置核查访问路径、设计变更及复核策略使用情况。\n核查访问先用 search。审阅已导出的变更用 deploy --plan-file 文件，执行时加 --apply。",
		Example:       "  firemon search --config edge.conf --src 10.0.0.5 --dst 172.16.0.10 --service tcp/443\n  firemon health --inventory fleet.yml --backup-dir ./backups",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.Version = ncli.Version()
	root.Flags().Bool("version", false, "显示版本")
	root.SetVersionTemplate("firemon {{.Version}}\n")
	o.registerSharedFlags(root)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if cmd.Name() == "deploy" && err.Error() == "unknown flag: --snapshot-name" {
			return &usageError{fmt.Errorf("%w，执行并验证变更后更新指定快照请用 --apply --refresh-snapshot 名称", err)}
		}
		return &usageError{fmt.Errorf("%w（查看 %s --help）", err, cmd.CommandPath())}
	})
	root.PersistentPreRunE = o.prepareCommand
	root.SetContext(ctx)
	settingsCmd := settings.Command(gatework(o.deps.Getenv), func(body []byte) error { _, err := yamlfile.ParseSettings(body); return err })
	configureSettings(settingsCmd, o)
	root.AddCommand(settingsCmd)
	root.AddCommand(newCacheCmd(o), newCheckCmd(o), newNATCmd(o), newBlockCmd(o), newDeployCmd(o), newCollectCmd(o), newSnapshotCmd(o), newHitsCmd(o), newConvergeCmd(o), newHealthCmd(o), newZonesCmd(o), newAuditCmd(o), newMigrateCmd(o), newParseCmd(o), newServicesCmd(o), newUsageCmd(o)) //nolint:contextcheck // cobra hands the context to RunE through cmd.Context()
	shareCommandFlags(root)
	localizeHelp(root)
	return root
}

// platform resolves the vendor and time zone flags.
func (o *options) platform(ctx context.Context) (bootstrap.Platform, error) {
	p, _, err := o.sourcePlatform(ctx)
	return p, err
}

func (o *options) sourcePlatform(ctx context.Context) (bootstrap.Platform, string, error) {
	name := o.vendor
	if name == "" && !o.single() {
		return bootstrap.Platform{}, "", &usageError{errors.New("该命令一次处理一台防火墙：请用 --snapshot-name 快照名、--config 配置文件或 --host 设备地址指定（已保存的快照见 firemon snapshot list）")}
	}
	var cfg backupConfig
	if o.file != "" {
		var err error
		if cfg, err = readBackup(ctx, o.file); err != nil {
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

// load reads the configuration from --config, --snapshot-name or the device.
func (o *options) load(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	if o.profile != nil {
		return o.loadEnvironment(ctx)
	}
	if o.snapshot != "" {
		return o.loadSnapshot(ctx)
	}
	p, raw, err := o.sourcePlatform(ctx)
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	src := workflow.Source{Platform: p, File: o.file, Host: o.device.host, Now: o.deps.Now}
	if o.file == "" {
		if o.read.Offline {
			return workflow.Loaded{}, p, &usageError{errors.New("--offline 需要配置备份、快照或环境缓存")}
		}
		client, err := o.device.client(p, o.deps.Getenv, o.deps.Environ)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
		raw, err = client.RunningConfig(ctx)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
	}
	loaded, err := src.Parse(ctx, raw)
	return loaded, p, err
}
