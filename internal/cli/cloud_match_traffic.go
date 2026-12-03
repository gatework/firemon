package cli

import (
	"strings"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

type cloudMatchTraffic struct {
	Rule     string          `json:"rule"`
	Original []traffic.Space `json:"original,omitempty"`
	Wire     []traffic.Space `json:"wire,omitempty"`
	Review   string          `json:"review,omitempty"`
}

// returnToOriginal keeps cloud matches tied to the requests known to pass
// the physical policy, including through address and service translations.
func (h hybridHandoff) returnToOriginal(matches []cloudMatchTraffic) {
	if len(matches) == 0 {
		return
	}
	var permitted traffic.Region
	ok := true
	switch h.path.Verdict {
	case query.VerdictAllowed:
		permitted = traffic.NewRegion(h.path.Original)
	case query.VerdictDenied:
	case query.VerdictUnset, query.VerdictIndeterminate, query.VerdictPartial:
		permitted, _, ok = physicalDecisions(h.path, h.path.Original)
	}
	for i, match := range matches {
		if !ok {
			matches[i] = cloudMatchTraffic{Rule: match.Rule, Wire: match.Original, Review: "上游策略尚未确认，无法核对本次请求抵达云端的范围"}
			continue
		}
		matches[i] = h.originalMatches(match, permitted)
	}
}

func (h hybridHandoff) originalMatches(scope cloudMatchTraffic, permitted traffic.Region) cloudMatchTraffic {
	result := cloudMatchTraffic{Rule: scope.Rule}
	if len(scope.Original) == 0 {
		return result
	}
	match := traffic.DisjointRegion(scope.Original...)
	var proven traffic.Region
	for _, packet := range permitted.Spaces() {
		wire := h.translation.Forward(packet)
		for _, seen := range match.Intersect(wire).Spaces() {
			original := h.translation.Before(seen).Intersect(packet)
			// A pool can produce several wire tuples from one request.
			// Report it as an original match only if every possible output
			// of that request piece belongs to this rule's exact cloud match.
			if original.IsEmpty() || !match.ContainsSpace(h.translation.Forward(original)) {
				result.Wire = scope.Original
				result.Review = "地址或端口转换尚不能确定此策略命中的完整原始范围"
				continue
			}
			proven = proven.Add(original)
		}
	}
	if proven.IsEmpty() && result.Review == "" {
		result.Wire = scope.Original
		result.Review = "此云端匹配范围内无已通过物理防火墙的请求流量"
	}
	result.Original = proven.Spaces()
	return result
}

func (o *options) printCloudMatchTraffic(p *printer, view reportView, match cloudMatchTraffic) {
	scopes := make([]report.AccessScope, 0, len(match.Original))
	for _, span := range match.Original {
		scopes = append(scopes, report.AccessScope{Src: span.Src.String(), Dst: span.Dst.String(), Service: span.Service.String()})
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
