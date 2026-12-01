package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"

	"github.com/gatework/firemon/internal/bootstrap"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"

	"github.com/gatework/firemon/hits"
)

func newHitsCmd(o *options) *cobra.Command {
	var name, command, file string
	var show bool
	cmd := &cobra.Command{
		Use:   "hits",
		Short: "采集（只读）、导入或查看策略命中计数",
		Long: "用只读命令读取设备（--host、--user）的策略命中计数，按快照名 --name 保存到 --snapshot-store；\n" +
			"--file 导入 JSON 或 CSV 格式的计数（列：rule,hits[,last_hit,first_hit,reset]）；--show 打印最近保存的计数。\n" +
			"converge 用它作为策略未被使用的证据。",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.profile != nil {
				return o.environmentHits(cmd, command)
			}
			if name == "" {
				return &usageError{errors.New("需要 --name 指定快照名称")}
			}
			if o.file != "" || o.snapshot != "" || o.fixedFleet {
				return &usageError{errors.New("hits 使用 --file 或 --name --show 读取本地计数")}
			}
			store, err := bootstrap.OpenSnapshots(o.store)
			if err != nil {
				return err
			}
			if show || (o.read.Offline && file == "") {
				snap, err := store.LatestHits(cmd.Context(), name)
				if err != nil {
					return &evidenceReadError{err, hitEvidence{Source: "unavailable", Failure: failure.Primary(err)}}
				}
				return printHits(o, cmd, snap, "stored")
			}
			snap, err := o.readHits(cmd, name, command, file)
			if err != nil {
				return &evidenceReadError{err, hitEvidence{Source: "unavailable", Failure: failure.Primary(err)}}
			}
			if err := store.SaveHits(cmd.Context(), name, snap); err != nil {
				return err
			}
			source := "collected"
			if file != "" {
				source = "file"
			}
			return printHits(o, cmd, snap, source)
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
	output, f, readErr := netconnector.ReadCounterOutput(ctx, env, *o.profile, inv, d, o.read.Mode(), command)
	if readErr != nil && output.Command == "" {
		return &evidenceReadError{readErr, f}
	}
	snap, err := p.ParseHits(output.Raw, d.ID, output.RecordedAt)
	if err != nil {
		f.Failure = failure.CodeInvalid
		return &evidenceReadError{errors.Join(err, readErr), f}
	}
	if f.Receipt.Source == cache.SourceFallback {
		fmt.Fprintf(cmd.ErrOrStderr(), "设备 %s 刷新失败（%s），使用 %s 的计数\n", d.Label(), f.Failure, output.RecordedAt)
	}
	if o.json {
		return errors.Join(readErr, ncli.WriteCommandResult(cmd, snap, f))
	}
	return errors.Join(readErr, printHits(o, cmd, snap, string(f.Receipt.Source)))
}

// readHits reads counters from a file or the device.
func (o *options) readHits(cmd *cobra.Command, name, command, file string) (hits.Snapshot, error) {
	now := o.deps.Now()
	if file != "" {
		fh, err := os.Open(file)
		if err != nil {
			return hits.Snapshot{}, err
		}
		defer fh.Close()
		snap, err := hits.Decode(fh, now, time.Time{})
		snap.Firewall = name
		return snap, err
	}
	p, err := o.platform()
	if err != nil {
		return hits.Snapshot{}, err
	}
	client, err := o.device.client(p, o.deps)
	if err != nil {
		return hits.Snapshot{}, err
	}
	if command == "" {
		command = p.HitCountCommand
	}
	text, err := client.Show(cmd.Context(), command)
	if err != nil {
		return hits.Snapshot{}, err
	}
	return p.ParseHits(text, name, now)
}

type hitEvidence struct {
	Failure    failure.Code `json:"failure,omitempty"`
	Source     string       `json:"source"`
	RecordedAt time.Time    `json:"recorded_at,omitzero"`
}

func printHits(o *options, cmd *cobra.Command, snap hits.Snapshot, source string) error {
	if o.json {
		return ncli.WriteCommandResult(cmd, snap, hitEvidence{Source: source, RecordedAt: snap.Taken})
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
	p.f("%s：%d 条计数，采集于 %s\n", snap.Firewall, len(snap.Counters), snap.Taken.Format(time.RFC3339))
	p.table("策略\t命中次数\t最近命中", rows)
	return p.err
}
