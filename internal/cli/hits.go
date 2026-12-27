package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/internal/bootstrap"
)

func newHitsCmd(o *options) *cobra.Command {
	var name, file string
	var verbose bool
	parent := &cobra.Command{Use: "hits", Short: "采集、导入和查看策略命中计数",
		Long: "设备命中计数属于单个物理成员。阿里云通过 hits collect 读取所选策略表中每个 UUID 的计数。收敛审查使用相应配置和观察窗口内的计数，评估集群时还需核对所有成员的证据。"}
	live := &cobra.Command{
		Use:     "collect [--environment 环境 | --host 地址 --vendor 厂商 --name 成员名]",
		Short:   "读取指定物理成员的策略命中计数",
		Long:    "直连设备时，比对采集前后的配置指纹并按 --name 归档。使用共享环境时，按 --select 选择物理成员，读取厂商默认策略集的计数（PAN-OS 为 vsys1 安全规则）。--offline 只读缓存，--live 强制刷新；JSON 附采集时间和回执。",
		Example: "  firemon hits --collect --host 192.0.2.10 --vendor paloalto --name edge-a\n  firemon hits --collect --environment lab --select site=dc1 --offline --json",
		Args: func(cmd *cobra.Command, args []string) error {
			if name == "" {
				return usageArgs(cobra.NoArgs)(cmd, args)
			}
			if o.read.Environment != "" || len(o.read.Select) > 0 || o.read.Offline {
				return &usageError{errors.New("--name 用于直连归档，查询共享环境计数请用 --environment 和 --select")}
			}
			return snapshotArgs(&name, "host", "vendor")(cmd, args)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudHits(cmd)
			}
			if o.profile != nil {
				if name != "" {
					return &usageError{errors.New("查询共享环境计数时请用 --select 选择清单成员；直连归档时用 --host、--vendor 和 --name")}
				}
				return o.environmentHits(cmd, verbose)
			}
			if o.read.Offline {
				return &usageError{errors.New("请用 --environment 选择缓存，或用 hits --show 查看本地归档")}
			}
			if name == "" || o.device.host == "" || o.vendor == "" {
				return &usageError{errors.New("请用 --environment 选择共享环境，或用 --name、--host 和 --vendor 指定直连成员")}
			}
			return o.saveHits(cmd, name, "", verbose)
		},
	}
	imp := &cobra.Command{
		Use:     "import --file 计数文件 --name 成员名",
		Short:   "从 JSON 或 CSV 文件归档策略命中计数",
		Long:    "CSV 需要表头 rule,hits，可选列为 last_hit、first_hit、reset 和 taken。时间使用 RFC 3339。taken 是设备采集时刻，导入时间单独记录。JSON 可保留设备身份、配置指纹和计数起点。",
		Example: "  firemon hits --import edge-a-counters.csv --name edge-a",
		Args:    snapshotArgs(&name, "file"),
		RunE:    func(cmd *cobra.Command, _ []string) error { return o.saveHits(cmd, name, file, verbose) },
	}
	imp.Flags().StringVar(&file, "file", "", "策略命中计数文件，支持 CSV、快照 JSON 及 hits 命令的 JSON 输出")
	show := &cobra.Command{
		Use:     "show --name 成员名",
		Short:   "查看该成员最近归档的计数及观察时间",
		Example: "  firemon hits --show edge-a -v",
		Args:    snapshotArgs(&name),
		RunE: func(cmd *cobra.Command, _ []string) error {
			snap, err := filestore.ReadLatestHits(cmd.Context(), o.store, name, netconnector.PrivateFiles{})
			if err != nil {
				return err
			}
			return printHits(o, cmd, snap, "stored", verbose)
		},
	}
	for _, c := range []*cobra.Command{live, imp, show} {
		c.Flags().StringVar(&name, "name", "", "命中计数所属物理成员名称")
		c.Flags().BoolVarP(&verbose, "verbose", "v", false, "逐条列出策略计数、首次命中、最近命中和复位时间")
	}
	parent.AddCommand(live, imp, show)
	return parent
}

func (o *options) saveHits(cmd *cobra.Command, name, file string, verbose bool) error {
	store, err := bootstrap.OpenHitStore(o.store)
	if err != nil {
		return err
	}
	baseline := filestore.Snapshot{Device: name}
	if o.fixedSet != nil {
		loaded, p, d, err := o.loadFixed(cmd.Context())
		if err != nil {
			return err
		}
		if d.ID != name {
			return &usageError{fmt.Errorf("--name %s 与所选物理成员 %s 不符", name, d.ID)}
		}
		baseline.Host = d.Mgmt.String()
		baseline.Vendor = p.Vendor
		baseline.Config = loaded.Config
		baseline.Fingerprint = loaded.Firewall.Fingerprint()
		baseline.ServiceBook = p.Services
		baseline.TimeZone = loaded.Config.Location.String()
		baseline.TimeZoneFallback = loaded.Config.TimeZoneFallback
		baseline.VirtualSystem = loaded.Config.VirtualSystem
	}
	var snap hits.Snapshot
	if file == "" {
		snap, err = o.collectHits(cmd, baseline)
	} else {
		snap, err = o.readHitFile(name, file)
	}
	if err != nil {
		return err
	}
	snap, err = baseline.BindHits(snap)
	if err != nil {
		return &usageError{fmt.Errorf("计数所属的设备与快照 %s 不符：%w", name, err)}
	}
	if err := store.SaveHits(cmd.Context(), name, snap); err != nil {
		return err
	}
	source := "collected"
	if file != "" {
		source = "file"
	}
	return printHits(o, cmd, snap, source, verbose)
}

func (o *options) environmentHits(cmd *cobra.Command, verbose bool) error {
	ctx := cmd.Context()
	inv, err := inventory.ReadFile(ctx, o.profile.Inventory)
	if err != nil {
		return err
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return err
	}
	d, v, err := filter.Select(inv, sel)
	if err != nil {
		return &usageError{err}
	}
	o.vendor = v.String()
	p, err := o.platform(ctx)
	if err != nil {
		return err
	}
	command, err := p.HitCommand("", "")
	if err != nil {
		return err
	}
	env := o.deps.layout()
	mode := o.read.Mode()
	if !o.read.Live && !o.read.Offline {
		mode = cache.ModeAuto
	} // This command explicitly collects counters.
	output, f, readErr := netconnector.ReadCounterOutput(ctx, env, *o.profile, inv, d, mode, command)
	return o.reportCounterEvidence(cmd, p, output, f, readErr, verbose)
}

func (o *options) reportCounterEvidence(cmd *cobra.Command, p bootstrap.Platform, output capture.Output, f cache.Freshness, readErr error, verbose bool) error {
	var result any
	if output.Command != "" {
		snap, err := p.ParseHitCounters("", output.Raw, f.Device.ID, output.RecordedAt)
		if err != nil {
			f.Failure = failure.CodeInvalid
			if f.Receipt != nil {
				f.Receipt.Failure = f.Failure
			}
			readErr = errors.Join(readErr, err)
		} else {
			snap.Host = f.Device.Mgmt.String()
			result = snap
			if readErr != nil {
				// Preserve the observed rows for diagnosis without making the
				// failed acquisition eligible for a subsequent counter import.
				type observed hits.Snapshot
				result = struct {
					observed
					Unconfirmed bool `json:"unconfirmed"`
				}{observed(snap), true}
			}
			if f.Receipt != nil && f.Receipt.Source == cache.SourceFallback {
				fmt.Fprintf(cmd.ErrOrStderr(), "设备 %s 刷新失败（%s），使用 %s 的缓存计数\n", f.Device.Label(), f.Failure, output.RecordedAt)
			}
			if !o.json {
				if readErr != nil {
					if _, err := fmt.Fprintln(cmd.OutOrStdout(), "本次采集未获确认，以下计数仅供诊断。"); err != nil {
						return errors.Join(readErr, err)
					}
				}
				return errors.Join(readErr, printHits(o, cmd, snap, "", verbose))
			}
		}
	}
	if o.json {
		return errors.Join(readErr, ncli.WriteCommandResult(cmd, result, []cache.Freshness{f}))
	}
	return readErr
}

func (o *options) readHitFile(name, file string) (hits.Snapshot, error) {
	fh, err := os.Open(file)
	if err != nil {
		return hits.Snapshot{}, &usageError{err}
	}
	defer fh.Close()
	snap, err := hits.Decode(fh, time.Time{}, time.Time{})
	if err != nil {
		return hits.Snapshot{}, &usageError{fmt.Errorf("无法解析命中计数文件 %s：%w", file, err)}
	}
	if name != "" && snap.Firewall != "" && snap.Firewall != name {
		return hits.Snapshot{}, &usageError{fmt.Errorf("计数属于 %s，与指定名称 %s 不符", snap.Firewall, name)}
	}
	if snap.Firewall == "" {
		snap.Firewall = name
	}
	if snap.ImportedAt.IsZero() {
		snap.ImportedAt = o.deps.Now()
	}
	return snap, nil
}

func (o *options) collectHits(cmd *cobra.Command, baseline filestore.Snapshot) (hits.Snapshot, error) {
	if _, err := filestore.BindHost(baseline.Host, o.device.host); err != nil {
		return hits.Snapshot{}, err
	}
	reader := *o
	if baseline.TimeZone != "" {
		reader.timezone, reader.timezoneDefault = baseline.TimeZone, baseline.TimeZoneFallback
		reader.book = ""
	}
	p, err := reader.hitPlatform(baseline)
	if err != nil {
		return hits.Snapshot{}, err
	}
	client, err := reader.deviceClient(p, reader.effectiveZone(baseline.TimeZone))
	if err != nil {
		return hits.Snapshot{}, err
	}
	return client.ReadHits(cmd.Context(), func(virtualSystem string) (string, error) {
		return p.HitCommand(virtualSystem, "")
	}, func(virtualSystem, output string) (hits.Snapshot, error) {
		return p.ParseHitCounters(virtualSystem, output, baseline.Device, o.deps.Now())
	})
}

// hitPlatform applies the same parser inputs to live counters and the archived configuration.
func (o *options) hitPlatform(baseline filestore.Snapshot) (bootstrap.Platform, error) {
	v, err := vendor("--vendor", o.vendor)
	if err != nil {
		return bootstrap.Platform{}, err
	}
	if baseline.Vendor.Valid() && v != baseline.Vendor {
		return bootstrap.Platform{}, &usageError{fmt.Errorf("--vendor %s 与已归档成员 %s 的厂商 %s 不符", v, baseline.Device, baseline.Vendor)}
	}
	book := baseline.ServiceBook
	if o.book != "" {
		book = o.bookInput
	}
	return platformFor(v, o.effectiveZone(baseline.TimeZone), book)
}

func printHits(o *options, cmd *cobra.Command, snap hits.Snapshot, source string, verbose bool) error {
	if o.json {
		return ncli.WriteCommandResult(cmd, snap, []struct {
			Source     string    `json:"source"`
			RecordedAt time.Time `json:"recorded_at,omitzero"`
		}{{source, snap.Taken}})
	}
	records := make(map[string]int, len(snap.Counters))
	var rules []string
	for _, row := range snap.Counters {
		if records[row.Rule] == 0 {
			rules = append(rules, row.Rule)
		}
		records[row.Rule]++
	}
	index := snap.Indexed()
	var positive, zero, ambiguous int
	var rows [][]string
	for _, id := range rules {
		counter, ok := index.Counter(id)
		switch {
		case !ok:
			ambiguous++
		case counter.Hits == 0:
			zero++
		default:
			positive++
		}
		if verbose {
			n := strconv.FormatUint(counter.Hits, 10)
			if !ok {
				n = "不确定"
			}
			rows = append(rows, []string{id, n, itoa(records[id]), hitTime(counter.FirstHit), hitTime(counter.LastHit), hitTime(counter.Reset)})
		}
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("物理成员 %s，计数覆盖 %d 条策略，有命中 %d 条，计数为零 %d 条，计数不确定 %d 条\n", snap.Firewall, len(rules), positive, zero, ambiguous)
	p.f("计数起点 %s，设备采集时间 %s\n", hitTime(snap.Since), hitTime(snap.Taken))
	if !snap.ImportedAt.IsZero() {
		p.f("本地导入时间 %s\n", hitTime(snap.ImportedAt))
	}
	if verbose {
		if len(rules) < len(snap.Counters) {
			p.f("同一策略有多条记录时取最大的正计数。重复零值无法确认，原始记录见 --json。\n")
		}
		p.table("策略\t命中次数\t记录数\t首次命中\t最近命中\t计数复位", rows)
	}
	return p.err
}

func hitTime(t time.Time) string {
	if t.IsZero() {
		return "未记录"
	}
	return t.Format(time.RFC3339)
}

func snapshotArgs(name *string, required ...string) cobra.PositionalArgs {
	return usageArgs(func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("请用 --name 指定物理成员名称")
		}
		if err := filestore.ValidateName(*name); err != nil {
			return fmt.Errorf("--name %q 不是有效的成员名称，请填写单个目录名（最长 128 字节）", *name)
		}
		for _, flag := range required {
			if cmd.Flags().Lookup(flag).Value.String() == "" {
				return fmt.Errorf("%s 需要 --%s，请查看 %s --help", cmd.CommandPath(), flag, cmd.CommandPath())
			}
		}
		return nil
	})
}
