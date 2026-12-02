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
	Environment string        `json:"environment,omitempty"`
	Model       int           `json:"model"`
	Created     time.Time     `json:"created"`
	Members     []orderMember `json:"members"`
	Rows        []orderRow    `json:"tickets"`
}

type orderMember struct {
	Timezone string              `json:"timezone,omitempty"`
	Services firemon.ServiceBook `json:"predefined_services,omitempty"`
	Source   planfile.Source     `json:"source,omitzero"`
	Cluster  string              `json:"cluster"`
	Device   inventory.Device    `json:"device"`
	Vendor   firemon.Vendor      `json:"vendor"`
	Expected evidence.Digest     `json:"expected"`
	File     string              `json:"plan_file,omitempty"`
	Digest   evidence.Digest     `json:"plan_digest,omitempty"`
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
	out := workOrder{Environment: o.orderEnvironment(), Model: firemon.ModelVersion, Created: o.deps.Now().UTC()}
	artifacts := map[string]string{}
	for _, res := range results {
		row := orderRow{Ticket: res.Ticket, DependsOn: res.DependsOn, DependencyLines: res.dependencyLines, Inside: res.Report.Inside, Premises: res.Report.Premises}
		for _, fw := range res.Report.Firewalls {
			row.Hops = append(row.Hops, orderHop{fw.Cluster, fw.Plan.ReviewedIntents()})
			if fw.Artifact != "" {
				artifacts[fw.Cluster] = fw.Artifact
			}
		}
		for _, cluster := range row.clusters() {
			if _, found := artifacts[cluster]; !found {
				artifacts[cluster] = ""
			}
		}
		out.Rows = append(out.Rows, row)
	}
	for _, cluster := range inv.Clusters() {
		path, used := artifacts[cluster]
		if !used {
			continue
		}
		target := reviewTarget(inv, platforms, cluster)
		if len(target.Devices) == 0 || !target.Devices[0].Evaluated {
			return fmt.Errorf("%s 缺少已评估的物理成员", cluster)
		}
		member := orderMember{Cluster: cluster, Device: target.Devices[0], Vendor: target.Platform.Vendor, Timezone: target.Firewall.Location().String(), Services: target.Platform.ServiceOverrides, Expected: evidence.Digest(target.Firewall.Fingerprint())}
		if id, ok := o.orderIdentity(member.Device.Host); ok {
			member.Source = planfile.Source{Environment: out.Environment, Member: id.ID, View: id.Labels["view"]}
		}
		if path != "" {
			doc, err := loadOrderPlan(cmd.Context(), path)
			if err != nil {
				return err
			}
			member.File, member.Digest, member.Expected = filepath.Base(path), doc.Digest(), doc.Expected()
			member.Source = doc.ObservationSource()
		}
		out.Members = append(out.Members, member)
		delete(artifacts, cluster)
	}
	if len(artifacts) != 0 {
		return errors.New("工单引用了未参与评估的设备")
	}
	if len(out.Members) == 0 {
		return nil
	}
	// The filename is the content address; renaming or altering it invalidates the review.
	body, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := disk.PrepareDir(dir); err != nil {
		return err
	}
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
	if order.Model != firemon.ModelVersion {
		return order, fmt.Errorf("%w：工单模型 %d，当前 %d，请从当前配置重新审阅", planfile.ErrModelVersion, order.Model, firemon.ModelVersion)
	}
	if len(order.Members) == 0 || len(order.Rows) == 0 || order.Created.IsZero() {
		return order, errors.New("工单不完整，请从当前配置重新审阅")
	}
	members := map[string]bool{}
	for _, m := range order.Members {
		if members[m.Cluster] || !m.valid() || order.Environment != "" && m.Source.Environment != "" && m.Source.Environment != order.Environment {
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

func (m orderMember) valid() bool {
	if m.Cluster == "" || !m.Expected.Valid() || !evidence.Digest(m.Device.Evidence.Fingerprint).Valid() || !m.Vendor.Valid() {
		return false
	}
	s := m.Source
	if (s.Environment == "") != (s.Member == "") || s.View != "" && s.Environment == "" || s.Environment != "" && s.Snapshot != "" {
		return false
	}
	if m.File == "" {
		return m.Digest == "" && string(m.Expected) == m.Device.Evidence.Fingerprint
	}
	return filepath.IsLocal(m.File) && filepath.Base(m.File) == m.File && m.Digest.Valid()
}
