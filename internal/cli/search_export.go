package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/query"
)

func orderSegment(cluster string, results []ticketResult) (*planfile.PartialOrder, error) {
	segment := &planfile.PartialOrder{Cluster: cluster}
	for _, row := range results {
		r := row.Report
		if r == nil {
			return nil, errors.New("缺少工单评估，无法导出分段")
		}
		data, err := json.Marshal(struct {
			Ticket  ticket
			Request query.Request
			Targets []firemon.ServiceTarget
		}{row.Ticket, r.Request, r.Targets})
		if err != nil {
			return nil, err
		}
		part := planfile.OrderRow{Line: row.Ticket.Line, Ticket: row.Ticket.ID, Request: evidence.DigestOf(data), Dependencies: row.DependencyLines, Report: &r.Assessment}
		segment.Rows = append(segment.Rows, part)
	}
	return segment, nil
}

// publishSearch seals every member and builds the order in a private staging
// directory before making any handoff visible. Publish the order last.
func (o *options) publishSearch(cmd *cobra.Command, dir string, results []ticketResult, build func(*options, string) error) (stageErr error) {
	started := time.Now()
	defer func() { o.stage(cmd.Context(), "publish", started, stageErr) }()
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		// Only an empty newly created directory can be removed.
		defer func() { _ = os.Remove(dir) }()
	}
	if err := disk.PrepareDir(dir); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".review-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	quiet := *o
	quiet.json = true
	if err := build(&quiet, stage); err != nil {
		return err
	}
	names, err := publishFiles(cmd.Context(), dir, stage)
	if err != nil {
		return err
	}
	for _, row := range results {
		r := row.Report
		if r.WorkOrder != "" {
			r.WorkOrder = filepath.Join(dir, filepath.Base(r.WorkOrder))
		}
		for i := range r.Firewalls {
			if fw := &r.Firewalls[i]; fw.Artifact != "" {
				fw.Artifact = filepath.Join(dir, filepath.Base(fw.Artifact))
			}
		}
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		if filepath.Ext(name) == ".order" {
			o.printReviewCommand(cmd, "order", "--verify", path)
		} else {
			o.printReviewCommand(cmd, "change", "--show", path)
		}
	}
	return nil
}

// Hard links give exclusive creation on the same filesystem. On error remove
// only entries created by this invocation, never a pre-existing approval.
func publishFiles(ctx context.Context, dir, stage string) (names []string, err error) {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return nil, err
	}
	var order string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".order" {
			order = e.Name()
		} else {
			names = append(names, e.Name())
		}
	}
	if order != "" {
		names = append(names, order)
	}
	var created []string
	defer func() {
		if err == nil {
			return
		}
		for _, name := range created {
			path := filepath.Join(dir, name)
			a, ea := os.Lstat(filepath.Join(stage, name))
			b, eb := os.Lstat(path)
			if ea == nil && eb == nil && os.SameFile(a, b) {
				err = errors.Join(err, os.Remove(path))
			}
		}
	}()
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src, dst := filepath.Join(stage, name), filepath.Join(dir, name)
		if err := os.Link(src, dst); err != nil {
			if !errors.Is(err, os.ErrExist) || !sameApproval(ctx, src, dst) {
				return nil, err
			}
			continue
		}
		created = append(created, name)
	}
	return names, disk.SyncDir(dir)
}

func sameApproval(ctx context.Context, src, dst string) bool {
	info, err := os.Lstat(dst)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	a, _, ea := disk.ReadFile(ctx, src, 64<<20)
	b, _, eb := disk.ReadFile(ctx, dst, 64<<20)
	return ea == nil && eb == nil && bytes.Equal(a, b)
}
