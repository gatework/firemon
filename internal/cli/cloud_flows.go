package cli

import (
	"fmt"
	"strings"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

const cloudFlowPageSize = 64

type cloudFlow struct {
	Source       string   `json:"src"`
	Destination  string   `json:"dst"`
	Service      string   `json:"service"`
	Applications []string `json:"applications,omitempty"`
	Verdict      string   `json:"verdict"`
}

// cloudFlows is the bounded display of original pairs. The encompassing
// report retains the whole-request verdict and all verified changes.
type cloudFlows struct {
	Sources      int         `json:"source_items"`
	Destinations int         `json:"destination_items"`
	Pairs        int         `json:"combinations"`
	Aggregated   bool        `json:"aggregated"`
	PageSize     int         `json:"page_size"`
	Pages        int         `json:"pages"`
	Page         int         `json:"page,omitempty"`
	Items        []cloudFlow `json:"items"`
}

type cloudFlowEvaluatorFunc = workflow.FlowEvaluator

func unprovenCloudFlow(traffic.Space) (string, error) { return "indeterminate", nil }

func cloudFlowEvaluator(intent cloud.Intent, evaluate cloudEvaluator) cloudFlowEvaluatorFunc {
	return func(part traffic.Space) (string, error) {
		d, err := evaluate(cloudPart(intent, part), nil)
		return d.Verdict, err
	}
}

func cloudPart(intent cloud.Intent, part traffic.Space) cloud.Intent {
	intent.Source, intent.Destination, intent.Service = part.Src.String(), part.Dst.String(), explicitProtocols(part.Service.String())
	return intent
}

func assessCloudFlows(req intake.Request, page int, verdict string, evaluate cloudFlowEvaluatorFunc) (*cloudFlows, error) {
	destinations := len(req.DstItems) + len(req.DstDomains)
	pairs := len(req.SrcItems) * destinations
	m := &cloudFlows{
		Sources: len(req.SrcItems), Destinations: destinations, Pairs: pairs, Aggregated: pairs > cloudFlowPageSize,
		PageSize: cloudFlowPageSize, Pages: (pairs + cloudFlowPageSize - 1) / cloudFlowPageSize, Page: page,
		Items: []cloudFlow{},
	}
	all := traffic.Space{Src: req.Src, Dst: req.Dst, Service: req.Service}
	if m.Aggregated && page == 0 {
		m.Items = cloudRequestScope(req, verdict).targets(req)
		return m, nil
	}
	if page > m.Pages {
		return m, nil
	}
	start := max(page-1, 0) * cloudFlowPageSize
	for n := start; n < min(start+cloudFlowPageSize, pairs); n++ {
		item, err := cloudFlowAt(req, all, n, m, verdict, evaluate)
		if err != nil {
			return nil, err
		}
		if item.Verdict == "same-endpoint" && !cloudSameEndpoint(req) && page == 0 {
			continue
		}
		m.Items = append(m.Items, item.targets(req)...)
	}
	return m, nil
}

// Discovery can leave an application request pending before a policy table
// is known. Keep independent targets distinct in both the table and summary.
func (f cloudFlow) targets(req intake.Request) []cloudFlow {
	if len(req.Targets) < 2 {
		return []cloudFlow{f}
	}
	rows := make([]cloudFlow, 0, len(req.Targets))
	for _, t := range req.Targets {
		row := f
		row.Service, row.Applications = explicitProtocols(t.Service.String()), nil
		if t.Application != "" {
			row.Applications = []string{t.Application}
		}
		rows = append(rows, row)
	}
	return rows
}

func cloudFlowAt(req intake.Request, all traffic.Space, n int, m *cloudFlows, verdict string, evaluate cloudFlowEvaluatorFunc) (cloudFlow, error) {
	src, dstIndex := req.SrcItems[n/m.Destinations], n%m.Destinations
	item := cloudFlow{Source: src.String(), Service: explicitProtocols(req.Service.String()), Applications: req.Applications, Verdict: verdict}
	if dstIndex >= len(req.DstItems) {
		item.Destination = req.DstDomains[dstIndex-len(req.DstItems)]
		return item, nil
	}
	dst := req.DstItems[dstIndex]
	item.Destination = dst.String()
	if _, single := src.Single(); single && src.Equal(dst) {
		item.Verdict = "same-endpoint"
		return item, nil
	}
	part := traffic.Space{Src: src, Dst: dst, Service: req.Service}
	if part.Equal(all) {
		return item, nil
	}
	current, err := evaluate(part)
	item.Verdict = current
	return item, err
}

func cloudSameEndpoint(req intake.Request) bool {
	_, single := req.Src.Single()
	return single && len(req.DstDomains) == 0 && req.Src.Equal(req.Dst)
}

func cloudRequestScope(req intake.Request, verdict string) cloudFlow {
	destinations := make([]string, 0, len(req.DstDomains)+1)
	if !req.Dst.IsEmpty() {
		destinations = append(destinations, req.Dst.String())
	}
	destinations = append(destinations, req.DstDomains...)
	return cloudFlow{Source: req.Src.String(), Destination: strings.Join(destinations, "、"),
		Service: explicitProtocols(req.Service.String()), Applications: req.Applications, Verdict: verdict}
}

func (f cloudFlow) serviceLabel() string {
	return flowServiceText(access.Flow{Service: f.Service, Applications: f.Applications, ExplicitApplications: len(f.Applications) > 0})
}

func (f cloudFlow) scope() string {
	return anyAddrText(f.Source) + " → " + anyAddrText(f.Destination) + " " + f.serviceLabel()
}

func cloudVerdict(verdict string) string {
	switch verdict {
	case "allowed":
		return "已放通"
	case "denied":
		return "已拒绝"
	case "partial":
		return "部分放通、部分拒绝"
	case "same-endpoint":
		return "源和目的为同一主机"
	default:
		return "需确认"
	}
}

func (m *cloudFlows) pageNote() string {
	switch {
	case m.Page > m.Pages:
		return fmt.Sprintf("共 %d 个源目组合，所选第 %d 页为空，共 %d 页", m.Pairs, m.Page, m.Pages)
	case m.Page > 0:
		pairs := min(m.PageSize, m.Pairs-(m.Page-1)*m.PageSize)
		return fmt.Sprintf("共 %d 个源目组合，显示第 %d/%d 页，本页 %d 对", m.Pairs, m.Page, m.Pages, pairs)
	case m.Aggregated:
		return fmt.Sprintf("%d 个源 × %d 个目的，共 %d 个组合，按范围汇总；--flow-page 1 查看逐对判定，共 %d 页", m.Sources, m.Destinations, m.Pairs, m.Pages)
	default:
		return ""
	}
}

func (m *cloudFlows) print(p *printer, view reportView) {
	if m == nil {
		return
	}
	p.f("\n")
	if note := m.pageNote(); note != "" {
		p.f("%s\n\n", note)
	}
	if len(m.Items) == 0 {
		return
	}
	if view.markdown {
		p.f("**访问判定**\n\n| 源 | 目的 | 服务 | 当前策略判定 |\n|---|---|---|---|\n")
		for _, item := range m.Items {
			mdRow(p, []string{anyAddrText(item.Source), anyAddrText(item.Destination), item.serviceLabel(), cloudVerdict(item.Verdict)})
		}
	} else {
		p.f("访问判定\n")
		for _, item := range m.Items {
			p.f("  %s  %s\n", item.scope(), cloudVerdict(item.Verdict))
		}
	}
	p.f("\n")
}
