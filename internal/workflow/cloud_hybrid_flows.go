package workflow

import (
	"slices"

	"github.com/gatework/firemon/inventory"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Evaluate checks the cloud decisions on the original packets the physical
// policy passes. Verdicts of two partial legs cannot be combined by label:
// the packets each leg permits might be disjoint.
func (h HybridHandoff) Evaluate(cloudVerdict string, evaluate FlowEvaluator) FlowEvaluator {
	return func(part traffic.Space) (string, error) {
		if h.path.Verdict == query.VerdictDenied || cloudVerdict == "denied" {
			return "denied", nil
		}
		if h.path.Verdict == query.VerdictAllowed {
			if cloudVerdict == "allowed" {
				return "allowed", nil
			}
			return h.evaluatePermitted(traffic.NewRegion(part), false, evaluate)
		}
		permit, deny, ok := physicalDecisions(h.path, part)
		switch {
		case !ok:
			return "indeterminate", nil
		case permit.IsEmpty():
			return "denied", nil
		case cloudVerdict == "allowed":
			return hybridVerdict(true, !deny.IsEmpty()), nil
		}
		return h.evaluatePermitted(permit, !deny.IsEmpty(), evaluate)
	}
}

const maxHandoffSlices = 64

func physicalDecisions(p *query.Path, part traffic.Space) (permit, deny traffic.Region, ok bool) {
	policyPart := p.PolicyPart(part)
	for _, d := range p.Decisions {
		for _, s := range d.Space.Intersect(policyPart).Spaces() {
			before := p.OriginalPart(s).Intersect(part)
			switch d.Outcome {
			case query.OutcomePermit:
				if deny.Overlaps(before) {
					return permit, deny, false
				}
				permit = permit.Add(before)
			case query.OutcomeDeny, query.OutcomeDefault:
				if permit.Overlaps(before) {
					return permit, deny, false
				}
				deny = deny.Add(before)
			case query.OutcomeUnknown, query.OutcomeUnset:
				return permit, deny, false
			}
			if permit.Len()+deny.Len() > maxHandoffSlices {
				return permit, deny, false
			}
		}
	}
	rest := traffic.NewRegion(part).SubtractRegion(permit).SubtractRegion(deny)
	return permit, deny, rest.IsEmpty()
}

func hybridVerdict(allow, deny bool) string {
	switch {
	case allow && deny:
		return "partial"
	case allow:
		return "allowed"
	default:
		return "denied"
	}
}

// FlowEvaluator decides one original traffic slice.
type FlowEvaluator func(traffic.Space) (string, error)

// Translation reports the verified transfer between physical and cloud coordinates.
func (h HybridHandoff) Translation() query.Translation { return h.translation }

// HybridHandoff binds an unambiguous physical path and its translation.
type HybridHandoff struct {
	path        *query.Path
	translation query.Translation
}

// HybridArrival identifies the traffic entering a cloud boundary.
func HybridArrival(tr inventory.Trace, original traffic.Space, t cloud.Target) (HybridHandoff, string) {
	var empty HybridHandoff
	if t.Boundary != "internet" || t.Direction != "in" {
		return empty, "此方向需要独立的云到设备路由或网关转发证据。"
	}
	if len(tr.Crossings) != 1 || len(tr.Ambiguous)+len(tr.ZonesNeeded)+len(tr.BridgeAssumed) > 0 {
		return empty, "设备到公网边界的路径尚未唯一定位。"
	}
	c := tr.Crossings[0]
	if c.Incomplete || c.ForwardingIssue != "" || len(c.ZoneConflicts) != 0 || len(c.Paths) != 1 {
		return empty, "设备缺少一条覆盖完整请求的确定转发路径。"
	}
	p := &c.Paths[0]
	if !p.Original.Equal(original) || p.Egress == "" || p.Incomplete || len(p.NATUncertain)+len(p.Conditions) > 0 {
		return empty, "设备出口、地址转换或转发条件仍需核实。"
	}
	x := p.Translations()
	if len(x) == 0 {
		h := HybridHandoff{path: p, translation: query.Translation{Original: original, Translated: original}}
		if h.hasVariableNAT(original) {
			return empty, "设备的转换地址范围相同，但单个报文的出口地址仍需核实。"
		}
		return h, ""
	}
	if len(x) == 1 && x[0].Original.Equal(original) {
		return HybridHandoff{path: p, translation: x[0]}, ""
	}
	return empty, "请求在设备上拆分为不同的转换范围，需按实际流量逐项核实。"
}

// CloudMatchTraffic relates a matched rule to its original packets.
type CloudMatchTraffic struct {
	Rule     string          `json:"rule"`
	Original []traffic.Space `json:"original,omitempty"`
	Wire     []traffic.Space `json:"wire,omitempty"`
	Review   string          `json:"review,omitempty"`
}

// ReturnToOriginal keeps cloud matches tied to the requests known to pass
// the physical policy, including through address and service translations.
func (h HybridHandoff) ReturnToOriginal(matches []CloudMatchTraffic) {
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
			matches[i] = CloudMatchTraffic{Rule: match.Rule, Wire: match.Original, Review: "上游策略尚未确认，无法核对本次请求抵达云端的范围"}
			continue
		}
		matches[i] = h.originalMatches(match, permitted)
	}
}

func (h HybridHandoff) evaluatePermitted(permit traffic.Region, deny bool, evaluate FlowEvaluator) (string, error) {
	var allow bool
	for _, s := range permit.Spaces() {
		wire := h.translation.Forward(s)
		if wire.IsEmpty() {
			return "indeterminate", nil
		}
		v, err := evaluate(wire)
		if err != nil {
			return "", err
		}
		switch v {
		case "allowed":
			allow = true
		case "denied":
			deny = true
		case "partial":
			if h.hasVariableNAT(wire) {
				return "indeterminate", nil
			}
			allow, deny = true, true
		default:
			return "indeterminate", nil
		}
	}
	return hybridVerdict(allow, deny), nil
}

func (h HybridHandoff) hasVariableNAT(wire traffic.Space) bool {
	if _, single := wire.Src.Single(); !single {
		if slices.ContainsFunc(h.path.SourceNAT, func(hit query.NATHit) bool { return hit.Static == nil }) {
			return true
		}
	}
	dnat := h.path.DestinationNAT
	_, single := wire.Dst.Single()
	return !single && dnat != nil && dnat.Static == nil
}

func (h HybridHandoff) originalMatches(scope CloudMatchTraffic, permitted traffic.Region) CloudMatchTraffic {
	result := CloudMatchTraffic{Rule: scope.Rule}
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
