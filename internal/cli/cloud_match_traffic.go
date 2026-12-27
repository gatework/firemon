package cli

import (
	"strings"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
)

func (o *options) printCloudMatchTraffic(p *printer, view reportView, match workflow.CloudMatchTraffic) {
	scopes := make([]access.Scope, 0, len(match.Original))
	for _, span := range match.Original {
		scopes = append(scopes, access.Scope{Src: span.Src.String(), Dst: span.Dst.String(), Service: span.Service.String()})
	}
	view.matchedRequests(p, "  ", scopes)
	if match.Review != "" {
		o.printCloudWireMatch(p, view, match.Wire)
		o.cloudHeading(p, "原始范围待核对", match.Review)
	}
}

func (o *options) printCloudWireMatch(p *printer, view reportView, wire []traffic.Space) {
	const title = "云端策略匹配范围"
	p.f("\n")
	if o.format == formatMarkdown {
		p.f("**%s**\n\n", title)
	} else {
		p.f("  %s\n", title)
	}
	visible := len(wire)
	if !view.detail {
		visible = min(visible, 64)
	}
	for _, space := range wire[:visible] {
		line := strings.Replace(trafficText(space.String()), " -> ", " → ", 1)
		if o.format == formatMarkdown {
			p.f("- %s\n", mdText(line))
		} else {
			p.f("    %s\n", line)
		}
	}
	if visible < len(wire) {
		p.f("  共 %d 个云端匹配范围，已列出前 %d 个。用 -v 或 --json 查看全部。\n", len(wire), visible)
	}
	p.f("\n")
}
