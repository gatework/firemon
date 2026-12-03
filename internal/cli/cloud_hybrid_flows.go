package cli

import (
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// evaluate checks the cloud decisions on the original packets the physical
// policy passes. Verdicts of two partial legs cannot be combined by label:
// the packets each leg permits might be disjoint.
func (h hybridHandoff) evaluate(cloudVerdict string, evaluate cloudFlowEvaluatorFunc) cloudFlowEvaluatorFunc {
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

func (h hybridHandoff) evaluatePermitted(permit traffic.Region, deny bool, evaluate cloudFlowEvaluatorFunc) (string, error) {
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

func (h hybridHandoff) hasVariableNAT(wire traffic.Space) bool {
	if _, single := wire.Src.Single(); !single {
		if slices.ContainsFunc(h.path.SourceNAT, func(hit query.NATHit) bool { return hit.Static == nil }) {
			return true
		}
	}
	dnat := h.path.DestinationNAT
	_, single := wire.Dst.Single()
	return !single && dnat != nil && dnat.Static == nil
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
