package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (o *options) bindCloudCache(root *cobra.Command) {
	for _, path := range [][]string{{"cache", "import"}, {"snapshot", "list"}, {"snapshot", "show"}} {
		cmd, _, _ := root.Find(path)
		cmd.Flags().String("journal", "", "云策略表的观测与执行记录`目录`（默认使用环境目录）")
		cmd.Flags().StringVar(&o.cloudTarget, "cloud-target", "", "核对拓扑中登记的云策略表及其观测")
		cmd.Flags().StringVar(&o.inventoryFile, "topology", "", "登记云策略表的拓扑 YAML")
		if cmd.Name() == "import" {
			cmd.Use = "import DIR | 云观测.json --cloud-target ID"
			check := cmd.Args
			cmd.Args = func(cmd *cobra.Command, args []string) error {
				if o.cloudTarget != "" {
					return usageArgs(cobra.ExactArgs(1))(cmd, args)
				}
				return check(cmd, args)
			}
		}
		run := cmd.RunE
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if o.cloudTarget == "" {
				if o.deps.operatorEnvironment != "" && cmd.Parent().Name() == "snapshot" {
					return o.physicalSnapshotView(cmd, args, run)
				}
				return run(cmd, args)
			}
			return o.cloudCache(cmd, args)
		}
	}
}

func (o *options) cloudCache(cmd *cobra.Command, args []string) error {
	if err := cloudFlags(cmd, "dry-run"); err != nil {
		return err
	}
	t, err := o.lookupCloudTarget(cmd.Context())
	if err != nil {
		return err
	}
	root, ctx := o.changeJournal(cmd), cmd.Context()
	switch cmd.Name() {
	case "import":
		return o.importCloudSnapshot(cmd, t, args[0])
	case "list":
		refs, err := workflow.CloudSnapshots(ctx, root, t)
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(cmd, refs)
		}
		p := &printer{w: cmd.OutOrStdout()}
		for _, x := range refs {
			var note string
			if x.FixedOnly {
				note = "　导入时观测时间超前，仅可按 ID 查看"
			}
			p.f("%s　%s　观测 %s　配置 %s%s\n", t.ID, x.ObservedAt, x.ID, x.Fingerprint, note)
		}
		return p.err
	default:
		if len(args) != 1 {
			return &usageError{errors.New("请指定云观测 ID")}
		}
		s, err := workflow.LoadFixedCloudSnapshot(ctx, root, t, args[0])
		if err != nil {
			return err
		}
		if o.json {
			return writeJSON(cmd, s)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "云策略表 %s　采集于 %s　%d 条策略　%d 个地址簿\n", t.ID, s.ObservedAt, len(s.Rules), len(s.Books))
		return err
	}
}

func (o *options) importCloudSnapshot(cmd *cobra.Command, t cloud.Target, path string) error {
	root, ctx := o.changeJournal(cmd), cmd.Context()
	var s cloud.Snapshot
	if err := readCloudJSON(cmd.Context(), path, &s); err != nil {
		return &usageError{err}
	}
	if t != s.Target || !s.Complete || s.ObservedAt.IsZero() {
		return &usageError{errors.New("文件须包含同一策略表的完整观测、身份和采集时刻")}
	}
	digest, err := s.Fingerprint()
	if err != nil {
		return err
	}
	dry, _ := cmd.Flags().GetBool("dry-run")
	if !dry {
		if err := o.bindJournal(cmd); err != nil {
			return err
		}
		if err := workflow.CheckCloudHistory(ctx, o.journals, t); err != nil {
			return err
		}
		if _, err := workflow.StoreCloudSnapshot(ctx, root, s); err != nil {
			return err
		}
	}
	if o.json {
		return writeJSON(cmd, map[string]any{"target": t, "fingerprint": digest, "dry_run": dry})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "云观测 %s　配置指纹 %s　仅预览 %t\n", t.ID, digest, dry)
	return err
}
