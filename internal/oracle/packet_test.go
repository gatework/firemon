package oracle_test

import (
	"fmt"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Only fixed skip categories enter corpus output. Diagnostic text is for
// synthetic fixtures. Reached includes possible matches before a fallback.
type comparison struct {
	skip, failure     string
	reached, conflict bool
}

func compare(fw *firemon.Firewall, engine *query.Engine, r *firemon.SecurityRule, p oracle.Packet) comparison {
	res, err := engine.Query(query.Request{
		Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: true,
	})
	if err != nil {
		return comparison{failure: fmt.Sprintf("rule %s %v: engine error %v", r.ID(), p, err)}
	}
	return checkPacket(fw, r, p, res)
}

// checkPacket checks policy on every reported branch, including conditional
// policy routes. It does not establish which routes or NAT rules exist.
func checkPacket(fw *firemon.Firewall, r *firemon.SecurityRule, p oracle.Packet, res *query.Result) comparison {
	switch {
	case res.Incomplete:
		return comparison{skip: "skipped_incomplete"}
	case len(res.ConfigurationGaps) != 0:
		return comparison{skip: "skipped_configuration_gap"}
	case len(res.UnknownZones) != 0:
		return comparison{skip: "skipped_unknown_zone"}
	case len(res.Paths) == 0:
		return comparison{skip: "skipped_no_path"}
	}
	var check comparison
	actions := make([]query.Outcome, len(res.Paths))
	deny := !res.Unrouted.IsEmpty()
	var permit, unknown bool
	original := traffic.Space{Src: host(p.Src), Dst: host(p.Dst), Service: p.Service()}
	for i := range res.Paths {
		path := &res.Paths[i]
		switch {
		case len(path.NATUncertain) != 0:
			return comparison{skip: "skipped_uncertain_nat"}
		case path.From == "" || path.To == "":
			return comparison{skip: "skipped_unknown_zone"}
		case !path.Original.Equal(original):
			return comparison{failure: fmt.Sprintf("packet %v: different original on path %d", p, i)}
		}
		policy := original
		if path.DestinationNAT != nil && fw.Semantics().PolicyDestination != firemon.AddressStageOriginal {
			policy.Dst, policy.Service = path.Translated.Dst, path.Translated.Service
		}
		if !path.Policy.Equal(policy) {
			return comparison{failure: fmt.Sprintf("packet %v: unexpected policy coordinates on path %d", p, i)}
		}
		q, single := point(policy, p)
		if !single {
			return comparison{skip: "skipped_nonpoint"}
		}
		q.From, q.To = path.From, path.To
		want := oracle.Decide(fw, q, at)
		if len(path.Decisions) != 1 || !path.Decisions[0].Space.ContainsSpace(policy) {
			return comparison{failure: fmt.Sprintf("packet %v: expected one decision covering policy", q)}
		}
		d := path.Decisions[0]
		if d.Rule != want.Rule || !slices.Equal(d.Possible, want.Possible) || d.FallbackOutcome != outcome(want) {
			return comparison{failure: fmt.Sprintf("packet %v: rule %s possible %v fallback %s, want %s %v %s",
				q, name(d.Rule), ids(d.Possible), d.FallbackOutcome, name(want.Rule), ids(want.Possible), outcome(want))}
		}
		check.reached = check.reached || want.Rule == r || slices.Contains(want.Possible, r)
		a := outcome(want)
		if !want.Settled() {
			a = query.OutcomeUnknown
		}
		actions[i] = a
		permit = permit || a == query.OutcomePermit
		deny = deny || a == query.OutcomeDefault || a == query.OutcomeDeny
		unknown = unknown || a == query.OutcomeUnknown
	}

	// Only one original packet is under test. Opposite settled outcomes,
	// including a possible pre-policy drop, make its fate indeterminate.
	check.conflict = permit && deny
	for i, action := range actions {
		d := res.Paths[i].Decisions[0]
		conflict := check.conflict && action != query.OutcomeUnknown
		if conflict {
			action = query.OutcomeUnknown
		}
		if d.PathConflict != conflict || d.Outcome != action {
			return comparison{failure: fmt.Sprintf("packet %v path %d: outcome %s conflict %t, want %s %t", p, i, d.Outcome, d.PathConflict, action, conflict)}
		}
	}
	expected := query.VerdictDenied
	if unknown || check.conflict {
		expected = query.VerdictIndeterminate
	} else if permit {
		expected = query.VerdictAllowed
	}
	if res.Verdict != expected {
		check.failure = fmt.Sprintf("packet %v: combined paths give %s, want %s", p, res.Verdict, expected)
	}
	return check
}

// A single ICMP type/code has no source port. Other portless protocols
// have neither port. Reconstructing the point tests only meaningful fields.
func point(s traffic.Space, p oracle.Packet) (oracle.Packet, bool) {
	src, ok1 := s.Src.Single()
	dst, ok2 := s.Dst.Single()
	if !ok1 || !ok2 || src.Is4() != dst.Is4() {
		return p, false
	}
	for r := range s.Service.All() {
		p.Src, p.Dst = src, dst
		p.Protocol, p.SrcPort, p.DstPort = r.ProtocolLow, r.Src.Low, r.Dst.Low
		return p, p.Service().Equal(s.Service)
	}
	return p, false
}
