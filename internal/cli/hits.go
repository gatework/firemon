package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/internal/bootstrap"
)

func newHitsCmd(o *options) *cobra.Command {
	var name, command, file string
	var show bool
	cmd := &cobra.Command{
		Use:   "hits",
		Short: "采集（只读）、导入或查看策略命中计数",
		Long: "用 --environment 查询已存的设备回显，--live 重新采集。用 --name 查看本地计数，配合 --host、--user 从设备采集并保存。\n" +
			"--file 导入 JSON 或 CSV 格式的计数（列：rule,hits[,last_hit,first_hit,reset,taken]）；taken 是采集时间。--show 打印最近保存的计数。\n" +
			"converge 用它作为策略未被使用的证据。",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.profile != nil {
				return o.environmentHits(cmd, command)
			}
			if name == "" {
				return &usageError{errors.New("需要 --name 指定快照名称")}
			}
			store, err := bootstrap.OpenSnapshots(o.store)
			if err != nil {
				return err
			}
			if show || (file == "" && (o.read.Offline || localSnapshotInput(cmd))) {
				snap, err := store.LatestHits(cmd.Context(), name)
				if err != nil {
					return err
				}
				return printHits(o, cmd, snap, "stored")
			}
			return o.saveNamedHits(cmd, store, name, command, file)
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "计数所属的快照名称")
	f.StringVar(&command, "command", "", "列出命中计数的只读命令（默认使用厂商命令）")
	f.StringVar(&file, "file", "", "从 JSON 或 CSV 文件导入计数，而不是读取设备")
	f.BoolVar(&show, "show", false, "打印最近保存的计数")
	o.read.Bind(cmd)
	cmd.MarkFlagsMutuallyExclusive("environment", "name")
	for _, flag := range []string{"file", "show"} {
		cmd.MarkFlagsMutuallyExclusive("live", flag)
		cmd.MarkFlagsMutuallyExclusive("environment", flag)
	}
	cmd.MarkFlagsMutuallyExclusive("show", "file")
	cmd.MarkFlagsMutuallyExclusive("command", "offline")
	cmd.MarkFlagsMutuallyExclusive("command", "show")
	cmd.MarkFlagsMutuallyExclusive("command", "file")
	return cmd
}

// saveNamedHits associates an import or a live collection with the named baseline.
func (o *options) saveNamedHits(cmd *cobra.Command, store *filestore.Store, name, command, file string) error {
	baseline, err := o.loadStored(cmd.Context(), store, name)
	if err != nil && !errors.Is(err, filestore.ErrNotFound) {
		return err
	}
	baseline.Device = name
	if file == "" {
		if _, err := snapshotHost(baseline.Host, o.device.host); err != nil {
			return err
		}
		if o.timezoneDefault && baseline.TimeZone != "" {
			o.timezone = baseline.TimeZone
		}
	}
	snap, err := o.readHits(cmd, name, command, file)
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
	return printHits(o, cmd, snap, source)
}

func (o *options) environmentHits(cmd *cobra.Command, command string) error {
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
	p, err := o.platform()
	if err != nil {
		return err
	}
	if command == "" {
		command = p.HitCountCommand
	}
	env := gatework(o.deps.Getenv)
	env.Environ = o.deps.Environ
	output, f, readErr := netconnector.ReadCounterEvidence(ctx, env, *o.profile, inv, d, o.observationMode(), command)
	if f.Receipt == nil {
		return readErr
	}
	return o.reportCounterEvidence(cmd, p, output, f, readErr)
}

// reportCounterEvidence emits the device receipt even when the session or
// parsing failed. Failed exports keep diagnostic rows outside the import format.
func (o *options) reportCounterEvidence(cmd *cobra.Command, p bootstrap.Platform, output capture.Output, f netconnector.CounterFreshness, readErr error) error {
	snap := hits.Snapshot{Firewall: f.Device.ID, Vendor: p.Vendor, Host: f.Device.Mgmt.String(), Taken: output.RecordedAt}
	if output.Raw != "" {
		parsed, err := p.ParseHits(output.Raw, f.Device.ID, output.RecordedAt)
		if err == nil {
			snap.Counters, snap.Taken, snap.Since = parsed.Counters, parsed.Taken, parsed.Since
		} else {
			readErr = errors.Join(readErr, failure.Wrap(failure.CodeIncomplete, "解析命中计数", err))
		}
	} else if readErr == nil {
		readErr = failure.New(failure.CodeIncomplete, "设备没有返回命中计数")
	}
	if readErr != nil {
		if !o.json {
			return readErr
		}
		f.Failure = cmp.Or(f.Failure, failure.Primary(readErr))
		f.Receipt.Failure = cmp.Or(f.Receipt.Failure, f.Failure)
		type observedSnapshot hits.Snapshot
		if snap.Counters == nil {
			snap.Counters = []hits.Counter{}
		}
		partial := struct {
			observedSnapshot
			Unconfirmed bool `json:"unconfirmed"`
		}{observedSnapshot(snap), true}
		return errors.Join(readErr, ncli.WriteCommandResult(cmd, partial, f))
	}
	if o.json {
		return ncli.WriteCommandResult(cmd, snap, f)
	}
	return printHits(o, cmd, snap, string(f.Receipt.Source))
}

// readHits reads counters from a file or the device.
func (o *options) readHits(cmd *cobra.Command, name, command, file string) (hits.Snapshot, error) {
	if file != "" {
		fh, err := os.Open(file)
		if err != nil {
			return hits.Snapshot{}, err
		}
		defer fh.Close()
		snap, err := hits.Decode(fh, time.Time{}, time.Time{})
		if err == nil && name != "" && snap.Firewall != "" && snap.Firewall != name {
			return hits.Snapshot{}, &usageError{fmt.Errorf("计数属于 %s，与指定名称 %s 不符", snap.Firewall, name)}
		}
		if snap.Firewall == "" {
			snap.Firewall = name
		}
		if snap.ImportedAt.IsZero() {
			snap.ImportedAt = o.deps.Now()
		}
		return snap, err
	}
	p, err := o.platform()
	if err != nil {
		return hits.Snapshot{}, err
	}
	counterPlatform := p
	p.Parse = o.observationParser(p, func(observed bootstrap.Platform) { counterPlatform = observed })
	client, err := o.device.client(p, o.deps)
	if err != nil {
		return hits.Snapshot{}, err
	}
	if command == "" {
		command = p.HitCountCommand
	}
	return client.ReadHits(cmd.Context(), command, func(output string) (hits.Snapshot, error) {
		return counterPlatform.ParseHits(output, name, o.deps.Now())
	})
}

func printHits(o *options, cmd *cobra.Command, snap hits.Snapshot, source string) error {
	if o.json {
		return ncli.WriteCommandResult(cmd, snap, struct {
			Source     string    `json:"source"`
			RecordedAt time.Time `json:"recorded_at,omitzero"`
		}{source, snap.Taken})
	}
	rows := make([][]string, 0, len(snap.Counters))
	for _, c := range snap.Counters {
		last := "-"
		if !c.LastHit.IsZero() {
			last = c.LastHit.Format(time.RFC3339)
		}
		rows = append(rows, []string{c.Rule, strconv.FormatUint(c.Hits, 10), last})
	}
	p := &printer{w: cmd.OutOrStdout()}
	taken := "未记录"
	if !snap.Taken.IsZero() {
		taken = snap.Taken.Format(time.RFC3339)
	}
	p.f("%s：%d 条计数，采集时间 %s\n", snap.Firewall, len(snap.Counters), taken)
	p.table("策略\t命中次数\t最近命中", rows)
	return p.err
}
