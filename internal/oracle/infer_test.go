package oracle_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// TestInference_Corpus checks the strict refinement and premise contracts
// (ADR 0017). Both runs use the same engine. This is not a second oracle.
func TestInference_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, c corpusCounts) bool {
		return checkInference(d.fw, c)
	})
}

func checkInference(fw *firemon.Firewall, c corpusCounts) bool {
	engine := query.New(fw, query.Options{})
	zones := zoneNames(fw)
	_, routed := fw.RoutingTable(fw.Semantics().DefaultVirtualRouter)
	common := []traffic.ServiceSet{traffic.PortService(traffic.ProtocolUDP, traffic.Port(53))}
	for _, port := range []uint16{22, 443, 3389, 8080, 9600} {
		common = append(common, traffic.PortService(traffic.ProtocolTCP, traffic.Port(port)))
	}
	start, mismatches, errors := c["probes"], c["mismatches"], c["probe_errors"]
	applicable := false
	for _, r := range fw.Rules() {
		if r.Ignored() {
			continue
		}
		applicable = true
		pairs := zonePairs(r, zones)
		if len(pairs) == 0 {
			c["probe_rules_no_zone_pair"]++
			continue
		}
		// Include a service from the rule itself on each compatible family,
		// in addition to probing ordinary services through normal routing.
		m := r.Match()
		if m.IsEmpty() {
			m = r.Bound()
		}
		sampled := false
		for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
			src, dst := firstHost(m.Src.Intersect(family)), firstHost(m.Dst.Intersect(family))
			if src.IsEmpty() || dst.IsEmpty() {
				continue
			}
			services := serviceEdges(familyService(m.Service, family.Equal(traffic.AnyIPv4())))
			if len(services) == 0 {
				continue
			}
			s := services[0]
			req := query.Request{Src: src, Dst: dst, At: at, FromZone: pairs[0][0], ToZone: pairs[0][1],
				Service: traffic.NewService(s.proto, traffic.Port(s.src), traffic.Port(s.dst))}
			checkProbe(engine, req, c)
			if !sampled {
				if routed {
					req.FromZone, req.ToZone = "", ""
				}
				for _, svc := range common {
					req.Service = svc
					checkProbe(engine, req, c)
				}
			}
			sampled = true
		}
		if !sampled {
			c["probe_rules_empty"]++
		}
	}
	if !applicable {
		c["inference_not_applicable"]++
		return true
	}
	if c["probes"] == start {
		c["inference_uncovered"]++
		return false
	}
	return c["mismatches"] == mismatches && c["probe_errors"] == errors
}

func checkProbe(engine *query.Engine, req query.Request, c corpusCounts) {
	c["probe_attempts"]++
	req.Strict = false
	inferred, err1 := engine.Query(req)
	req.Strict = true
	strict, err2 := engine.Query(req)
	switch {
	case err1 != nil || err2 != nil:
		c["probe_errors"]++
		return
	case strict.Incomplete || inferred.Incomplete:
		c["probe_incomplete"]++
		return
	case len(strict.Paths) == 0 && len(inferred.Paths) == 0:
		c["probe_no_path"]++
		return
	}
	c["probes"]++
	if strict.Verdict == query.VerdictIndeterminate {
		c["indeterminate_strict"]++
	}
	if inferred.Verdict == query.VerdictIndeterminate {
		c["indeterminate_inferred"]++
	}
	switch {
	case len(strict.Paths) == 0 || len(inferred.Paths) == 0:
		c["probe_path_mismatch"]++
	case strict.Verdict != query.VerdictIndeterminate && inferred.Verdict != strict.Verdict:
		c["probe_verdict_mismatch"]++
	case strict.Verdict == query.VerdictIndeterminate && inferred.Verdict == query.VerdictAllowed:
		c["probe_refined_allowed"]++
		if premisesCover(strict, inferred) {
			return
		}
		c["probe_missing_premise"]++
	default:
		return
	}
	c["mismatches"]++
}

// An assumption on a different interface or a disjoint service must not
// justify a newly permitted packet. Inference can split one strict branch.
func premisesCover(strict, inferred *query.Result) bool {
	type branch struct {
		vr, exitVR, from, to, ingress, egress, policy string
		next                                          netip.Addr
		dnat                                          *firemon.NATRule
		static                                        *firemon.StaticMapping
	}
	key := func(p *query.Path) branch {
		k := branch{vr: p.VirtualRouter, exitVR: p.EgressVirtualRouter, from: p.From, to: p.To, ingress: p.Ingress,
			egress: p.Egress, policy: p.PolicyRoute, next: p.PolicyNextHop}
		if n := p.DestinationNAT; n != nil {
			k.dnat, k.static = n.Rule, n.Static
		}
		return k
	}
	proofs := make(map[branch][]traffic.Space)
	for i := range inferred.Paths {
		p := &inferred.Paths[i]
		for _, d := range p.Decisions {
			if d.Outcome == query.OutcomePermit && (p.AppDecisive || slices.ContainsFunc(d.Assumed, func(r *firemon.SecurityRule) bool {
				return r.Action() != firemon.ActionPermit
			})) {
				k := key(p)
				proofs[k] = append(proofs[k], d.Space.Spaces()...)
			}
		}
	}
	unknown := false
	for i := range strict.Paths {
		p := &strict.Paths[i]
		if p.Verdict != query.VerdictIndeterminate {
			continue
		}
		covered := traffic.NewRegion(proofs[key(p)]...)
		for _, s := range p.Region(query.OutcomeUnknown).Spaces() {
			unknown = true
			if !covered.ContainsSpace(s) {
				return false
			}
		}
	}
	return unknown
}

// firstHost prefers a nonzero address without leaving a singleton selector.
func firstHost(s traffic.AddressSet) traffic.AddressSet {
	rs := s.Ranges()
	if len(rs) == 0 {
		return traffic.AddressSet{}
	}
	a := rs[0].From()
	if a.IsUnspecified() && a != rs[0].To() {
		a = a.Next()
	}
	return host(a)
}
