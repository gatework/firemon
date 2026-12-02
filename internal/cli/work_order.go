package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/report"
)

// A work order binds the original requests, including unchanged hops, to the
// exact member plans that were exported together. Sibling exports are unrelated.
type workOrder struct {
	Model   int           `json:"model"`
	Created time.Time     `json:"created"`
	Members []orderMember `json:"members"`
	Rows    []orderRow    `json:"tickets"`
}

type orderMember struct {
	Cluster  string           `json:"cluster"`
	Device   inventory.Device `json:"device"`
	Source   planfile.Source  `json:"source,omitzero"`
	Vendor   firemon.Vendor   `json:"vendor"`
	Expected evidence.Digest  `json:"expected"`
	File     string           `json:"plan_file,omitempty"`
	Digest   evidence.Digest  `json:"plan_digest,omitempty"`
}

type orderRow struct {
	Premises        []report.Premise `json:"premises,omitempty"`
	Ticket          ticket           `json:"ticket"`
	DependsOn       []string         `json:"depends_on,omitempty"`
	DependencyLines []int            `json:"depends_on_lines,omitempty"`
	Hops            []orderHop       `json:"hops,omitempty"`
	Inside          []report.Inside  `json:"inside,omitempty"`
}

type orderHop struct {
	Cluster string          `json:"cluster"`
	Intents []design.Intent `json:"intents"`
}

func loadOrderPlan(ctx context.Context, path string) (*planfile.Document, error) {
	data, _, err := disk.ReadFile(ctx, path, 64<<20)
	if err != nil {
		return nil, err
	}
	return planfile.Decode(data)
}

func (o *options) exportOrder(cmd *cobra.Command, dir string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, results []ticketResult) error {
	out := workOrder{Model: firemon.ModelVersion, Created: o.deps.Now().UTC()}
	members := map[string]orderMember{}
	for _, res := range results {
		row := orderRow{Ticket: res.Ticket, DependsOn: res.DependsOn, DependencyLines: res.dependencyLines, Inside: res.Report.Inside, Premises: res.Report.Premises}
		for _, fw := range res.Report.Firewalls {
			row.Hops = append(row.Hops, orderHop{fw.Cluster, fw.Plan.ReviewedIntents()})
			if fw.Artifact == "" || members[fw.Cluster].File != "" {
				continue
			}
			t := reviewTarget(inv, platforms, fw.Cluster)
			doc, err := loadOrderPlan(cmd.Context(), fw.Artifact)
			if err != nil {
				return err
			}
			members[fw.Cluster] = orderMember{Cluster: fw.Cluster, Device: t.Devices[0], Vendor: t.Platform.Vendor, Source: doc.ObservationSource(), Expected: doc.Expected(), File: filepath.Base(fw.Artifact), Digest: doc.Digest()}

		}
		out.Rows = append(out.Rows, row)
	}
	if len(members) == 0 {
		return nil
	}
	for _, row := range out.Rows {
		for _, cluster := range row.clusters() {
			if _, ok := members[cluster]; ok {
				continue
			}
			t := reviewTarget(inv, platforms, cluster)
			m := orderMember{Cluster: cluster, Device: t.Devices[0], Vendor: t.Platform.Vendor, Expected: evidence.Digest(t.Firewall.Fingerprint())}
			for _, e := range o.fleetEvidence {
				if e.Device == m.Device.Name {
					m.Source = planfile.Source{Environment: e.Environment, Member: e.Device, View: e.View}
					break
				}
			}
			members[cluster] = m
		}
	}
	for _, c := range inv.Clusters() {
		if m, ok := members[c]; ok {
			out.Members = append(out.Members, m)
		}
	}
	// The filename is the content address; renaming or altering it invalidates the review.
	body, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	path := filepath.Join(dir, string(evidence.DigestOf(body))+".order")
	if _, err = disk.WriteFile(cmd.Context(), path, body); err != nil {
		return err
	}
	for _, res := range results {
		res.Report.WorkOrder = path
	}
	cmd.PrintErrln("整单复核文件", path)
	return nil
}

func (row orderRow) clusters() []string {
	var names []string
	for _, h := range row.Hops {
		names = append(names, h.Cluster)
	}
	for _, s := range row.Inside {
		if !slices.Contains(names, s.Cluster) {
			names = append(names, s.Cluster)
		}
	}
	return names
}

func readOrder(ctx context.Context, path string) (workOrder, error) {
	var order workOrder
	data, sha, err := disk.ReadFile(ctx, path, 64<<20)
	if err != nil {
		return order, err
	}
	if filepath.Base(path) != sha+".order" {
		return order, errors.New("工单文件名与内容摘要不符，请使用导出时的文件名和原件")
	}
	if err = json.Unmarshal(data, &order); err != nil {
		return order, err
	}
	if order.Model != firemon.ModelVersion || len(order.Members) == 0 || len(order.Rows) == 0 || order.Created.IsZero() {
		return order, errors.New("工单不完整或解析版本已更新，请从当前配置重新审阅")
	}
	members := map[string]bool{}
	for _, m := range order.Members {
		if m.Cluster == "" || members[m.Cluster] || !m.Expected.Valid() || !evidence.Digest(m.Device.Evidence.Fingerprint).Valid() || !m.Vendor.Valid() ||
			(m.File != "" && (!filepath.IsLocal(m.File) || filepath.Base(m.File) != m.File || !m.Digest.Valid())) || (m.File == "" && (m.Digest != "" || string(m.Expected) != m.Device.Evidence.Fingerprint)) {
			return order, errors.New("工单包含无效成员或设备方案引用")
		}
		members[m.Cluster] = true
	}
	lines := map[int]bool{}
	for _, row := range order.Rows {
		if row.Ticket.Line <= 0 || lines[row.Ticket.Line] || len(row.clusters()) == 0 {
			return order, errors.New("工单缺少请求行或经过的成员")
		}
		for _, c := range row.clusters() {
			if !members[c] {
				return order, fmt.Errorf("工单缺少成员 %s", c)
			}
		}
		for _, dep := range row.DependencyLines {
			if !lines[dep] {
				return order, fmt.Errorf("工单第 %d 行的前序依赖无效", row.Ticket.Line)
			}
		}
		lines[row.Ticket.Line] = true
	}
	return order, nil
}
