package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/snapshot"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/yamlfile"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/settings"

	"github.com/gatework/netops/v2/term"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// Deps are the process resources the commands use.
type Deps struct {
	// Logger receives redacted stage diagnostics. A nil logger disables them.
	Logger *slog.Logger
	// Program is the executable used for copyable follow-up commands.
	Program             string
	operatorEnvironment string
	// CloudClient supplies a scoped Cloud Firewall client. A nil factory uses the signed official SDK.
	CloudClient func(region string) (workflow.CloudAPI, error)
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
	// ExitFindings reports a definite finding, such as a policy that
	// needs a change to allow or block the requested traffic.
	ExitFindings = term.ExitFindings
	// ExitUndecided reports a result that needs a person: rules that
	// cannot be evaluated offline, a NAT publication that would take over
	// another server's address, or a change that failed verification.
	ExitUndecided = term.ExitUndecided
)

var (
	// errFindings makes Run return ExitFindings after printing the result.
	errFindings = errors.New("policy change required")
	// errUndecided makes Run return ExitUndecided after printing the result.
	errUndecided = errors.New("needs confirmation")
)

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string, deps Deps) (exitCode int) {
	output := term.NewCommandOutput(deps.Stdout)
	started := time.Now()
	defer func() {
		output.Finish(&exitCode)
		if deps.Logger != nil && !deps.layout().Managed() {
			logOutcome(ctx, deps.Logger, started, exitCode)
		}
	}()
	deps.Stdout = output
	o := &options{deps: &deps}
	root := o.root(ctx)
	ncli.Configure(root)
	bindResultSchemas(root)
	root.SetIn(deps.Stdin)
	root.SetOut(deps.Stdout)
	root.SetErr(deps.Stderr)
	cmd, err := executeCLI(ctx, root, args, deps.Program)
	if o.readErr != nil && (err == nil || errors.Is(err, errFindings) || errors.Is(err, errUndecided)) {
		err = o.readErr
	}
	if input, ok := errors.AsType[*intake.InputError](err); ok {
		jsonOutput, _ := cmd.Flags().GetBool("json")
		format, _ := cmd.Flags().GetString("format")
		if (jsonOutput || format == "json") && !errors.Is(input, intake.ErrAmbiguousService) {
			err = errors.Join(err, writeResult(cmd, struct {
				Notes []intake.Note `json:"notes"`
			}{input.Notes}, nil))
		}
	} else if read, ok := errors.AsType[*evidenceReadError](err); ok {
		jsonOutput, _ := cmd.Flags().GetBool("json")
		format, _ := cmd.Flags().GetString("format")
		dump, _ := cmd.Flags().GetBool("dump")
		if jsonOutput || format == "json" || dump {
			err = errors.Join(err, writeResult(cmd, nil, []any{read.freshness}))
		}
	}
	if code, ok := patrol.ExitCode(err); ok {
		return code
	}
	BindResultSchema(cmd)
	ncli.ConfigureFailure(output, cmd, args, err)
	code := ncli.ExitCode(err)
	switch {
	case err == nil:
		return code
	case errors.Is(err, errCollectIncomplete):
		return ExitError
	case code != term.ExitInterrupted && errors.Is(err, errFindings):
		return ExitFindings
	case code != term.ExitInterrupted && errors.Is(err, errUndecided):
		return ExitUndecided
	default:
		msg := localizeError(err)
		if !strings.HasPrefix(msg, "firemon") {
			msg = "firemon: " + msg
		}
		if code == term.ExitError && (errors.Is(err, bootstrap.ErrMultipleVirtualSystems) || errors.Is(err, bootstrap.ErrChangeVirtualSystem) || errors.Is(err, filestore.ErrPending)) {
			code = ExitUndecided
		}
		fmt.Fprintln(deps.Stderr, output.Diagnostic(code, msg))
		return code
	}
}

// usageArgs marks positional argument errors at the validation boundary.
func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd, args); err != nil {
			if len(args) > 0 && !cmd.HasSubCommands() && strings.HasPrefix(err.Error(), "unknown command ") {
				return &usageError{fmt.Errorf("%s 不接受位置参数 %q，请用 %s --help 查看可用参数", cmd.CommandPath(), args[0], cmd.CommandPath())}
			}
			if strings.HasPrefix(err.Error(), "accepts ") {
				return &usageError{fmt.Errorf("%w（查看 %s --help）", err, cmd.CommandPath())}
			}
			return &usageError{err}
		}
		return nil
	}
}

// usageError marks invalid flags or arguments.
type usageError struct{ err error }

func (e *usageError) Error() string        { return e.err.Error() }
func (e *usageError) Unwrap() error        { return e.err }
func (e *usageError) Is(target error) bool { return target == ncli.ErrUsage }

// options are the flags shared by every command.
type options struct {
	searchStoredDNS  bool
	deviceDNS        bool
	deviceDNSFile    string
	dns              searchDNS
	journals         filestore.Journals
	topology         *yamlfile.File
	discoveredCloud  *cloud.Snapshot
	cloudTarget      string
	cloudSnapshot    string
	environmentName  string
	toolDir          string
	collectParallel  int
	collectDir       string
	hitsDirectory    string
	format           string
	timezoneExplicit bool
	fixedSet         *snapshot.Set
	pinned           *configuration.SnapshotSet
	fleetEvidence    []readEvidence
	missingConfigs   []string
	policyGaps       []inventory.CoverageGap
	fleetReviewGaps  []inventory.CoverageGap
	expectedMembers  []inventory.Membership
	expectedDevices  []device.Device
	read             ncli.ReadOptions
	readErr          error
	profile          *nbootstrap.Environment
	// topologyProfile supplies read-only device access when the topology uses swtele's inventory.
	topologyProfile *nbootstrap.Environment
	evidence        *readEvidence
	settings        string
	noSettings      bool
	deps            *Deps
	vendor          string
	file            string
	snapshotID      string
	store           string
	book            string
	bookInput       firemon.ServiceBook
	// inventoryFile holds the operator inventory.
	inventoryFile  string
	inlineTopology bool
	timezone       string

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
		Short:         "查询防火墙策略、核查流量并设计变更",
		Long:          "用设备配置或阿里云云防火墙策略表核查访问路径、设计和执行变更、收敛及迁移策略。\n从 search 核对访问。用 change --show 审阅设备方案，用 order --verify 离线复核整张工单。",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.Version = ncli.Version()
	root.Example = "  firemon collect\n  firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22"
	root.SetVersionTemplate("firemon {{.Version}}\n")
	f := root.PersistentFlags()
	f.StringVar(&o.settings, "settings", "", "工具运行设置 YAML 文件")
	f.BoolVar(&o.noSettings, "no-settings", false, "仅跳过可选模块设置，保留环境配置与凭据")
	root.MarkFlagsMutuallyExclusive("settings", "no-settings")
	f.StringVar(&o.read.Environment, "environment", "", "设备环境")
	f.BoolVar(&o.json, "json", false, "输出 JSON")

	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &usageError{err} })
	//nolint:contextcheck // cobra hands the command context to resolveDefaults through cmd.Context()
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Name() == "patrol" || cmd.Name() == "review" {
			if o.settings != "" || o.noSettings {
				return &usageError{errors.New("patrol 只读环境内的 config/firemon/patrol.yml，不接受设置覆盖")}
			}
			return o.resolveFormat(cmd)
		}
		if err := o.bindOperation(cmd); err != nil {
			return err
		}
		if cmd == root || cmd.Name() == "help" || cmd.Name() == "completion" || cmd.Parent() != nil && (cmd.Parent().Name() == "settings" || cmd.Parent().Name() == "completion") {
			return nil
		}
		if err := o.validateDeviceFlags(cmd); err != nil {
			return err
		}
		if err := o.resolveFormat(cmd); err != nil {
			return err
		}
		start := time.Now()
		err := o.resolveDefaults(cmd)
		o.stage(cmd.Context(), "load", start, err)
		if err != nil {
			return err
		}
		return o.selectJournal(cmd)
	}
	root.SetContext(ctx)
	settingsCmd := settings.Command(deps.layout(), settings.WithSnapshotIDs(func(body []byte) error {
		return ValidateDocument(deps.layout(), nbootstrap.SettingsFile{Body: body})
	}, "snapshot"))
	if deps.operatorEnvironment != "" {
		show, _, _ := settingsCmd.Find([]string{"show"})
		show.RunE = o.showOperatorSettings
	}
	validate, _, _ := settingsCmd.Find([]string{"validate"})
	validate.PreRunE = func(_ *cobra.Command, args []string) error {
		if len(args) == 0 && o.noSettings {
			return &usageError{errors.New("没有可校验的设置文件，请用 settings --validate --settings 文件路径 指定 YAML 文件")}
		}
		return nil
	}
	root.AddCommand(settingsCmd, &cobra.Command{Use: "config", Short: "查看配置、地址引用、预定义服务和区域网段"})
	root.AddCommand(newCacheCmd(o, cachecmd.Command), newCacheCmd(o, cachecmd.Snapshots), newCheckCmd(o), newNATCmd(o), newBlockCmd(o), newChangeCmd(o), newOrderCmd(o), newCollectCmd(o), newHitsCmd(o), newConvergeCmd(o), newHealthCmd(o), newZonesCmd(o), newAuditCmd(o), newMigrateCmd(o), newParseCmd(o), newServicesCmd(o), newUsageCmd(o), newObjectsCmd(o)) //nolint:contextcheck // cobra hands the context to RunE through cmd.Context()
	o.bindOperationFlags(root)
	o.bindCloudCommands(root) //nolint:contextcheck // Registered Cobra callbacks consume the execution context from cmd.Context().
	root.AddCommand(patrol.Command("firemon", ReadPatrol, deps.layout()), patrol.ReviewCommand("firemon", ReadPatrol, deps.layout()))
	ncli.ApplySections(root,
		ncli.Section{ID: "baseline", Title: "配置与设备基线", Commands: []string{"cache", "collect", "config", "parse", "settings", "snapshot"}},
		ncli.Section{ID: "access", Title: "访问核查与路径定位", Commands: []string{"search", "nat", "usage", "zones", "predefined-service"}},
		ncli.Section{ID: "change", Title: "变更设计与复核", Commands: []string{"block", "change", "migrate", "order"}},
		ncli.Section{ID: "audit", Title: "审计、收敛与命中分析", Commands: []string{"patrol", "review", "audit", "converge", "health", "hits"}},
	)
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
		return bootstrap.Platform{}, "", &usageError{errors.New("该命令一次处理一台防火墙：请用 --environment 和 --select 选择设备，或提供 --snapshot 快照 ID")}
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
	o.timezone = o.effectiveZone(cfg.zone)
	p, err := platformFor(v, o.timezone, o.bookInput)
	return p, cfg.text, err
}

func (o *options) effectiveZone(deviceZone string) string {
	if o.timezoneDefault && deviceZone != "" {
		return deviceZone
	}
	return o.timezone
}

func platformFor(v firemon.Vendor, zone string, book firemon.ServiceBook) (bootstrap.Platform, error) {
	loc, err := configuration.Location(zone)
	if err != nil {
		return bootstrap.Platform{}, &usageError{fmt.Errorf("时区 %q 无效，请用 --timezone 指定 IANA 名称，例如 Asia/Shanghai", zone)}
	}
	return bootstrap.Lookup(v, loc, book)
}

// load reads the selected fixed set, environment observation, local file or device.
func (o *options) load(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	if o.fixedSet != nil {
		l, p, _, err := o.loadFixed(ctx)
		return l, p, err
	}
	if o.profile != nil {
		return o.loadEnvironment(ctx)
	}
	p, raw, err := o.sourcePlatform(ctx)
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	if o.file == "" {
		if o.read.Offline {
			return workflow.Loaded{}, p, &usageError{errors.New("--offline 需要配置备份、快照或环境缓存")}
		}
		client, err := o.deviceClient(p, o.timezone)
		if err != nil {
			return workflow.Loaded{}, p, err
		}
		return o.loadDirect(ctx, p, client)
	}
	src := workflow.Source{Platform: p, File: o.file, Host: o.device.host, Now: o.deps.Now}
	loaded, err := o.parseSource(ctx, src, raw, o.timezone)
	return loaded, p, err
}
