package query_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Exercise ADR 0017 without a private corpus. The first rule denies so
// incorrectly dismissing any of its conditions exposes a broad permit.
func TestInferenceRefinesStrictVerdicts(t *testing.T) {
	t.Parallel()
	probes := inferenceProbes(t)
	criteria := []firemon.Condition{
		firemon.ApplicationCondition("https"),
		firemon.Criterion(firemon.ConditionUser, "user ops", "ops"),
		firemon.Criterion(firemon.ConditionURLCategory, "category news", "news"),
		firemon.Criterion(firemon.ConditionDomain, "domain-book example", "example"),
		firemon.Criterion(firemon.ConditionOther, "unknown"),
	}
	dst := []firemon.AddressRef{inline("172.16.0.10/32"), firemon.NamedAddress("cdn")}
	for _, tc := range []struct {
		name string
		rule firemon.SecurityRuleSpec
	}{
		{"any", firemon.SecurityRuleSpec{}},
		{"mixed", firemon.SecurityRuleSpec{Destination: dst}},
		{"negated", firemon.SecurityRuleSpec{Destination: dst, NegateDestination: true}},
		{"unknown object", firemon.SecurityRuleSpec{Destination: append(slices.Clone(dst), firemon.NamedAddress("absent"))}},
		{"source", firemon.SecurityRuleSpec{Source: []firemon.AddressRef{inline("10.0.0.9/32"), firemon.NamedAddress("cdn")}}},
		{"application default", firemon.SecurityRuleSpec{DefaultPorts: true}},
		{"unknown service", firemon.SecurityRuleSpec{Services: []string{"https", "unknown"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for mask := range 1 << len(criteria) {
				first := tc.rule
				first.ID, first.Action = "first", firemon.ActionDeny
				for i, c := range criteria {
					if mask&(1<<i) != 0 {
						first.Conditions = append(first.Conditions, c)
					}
				}
				cfg := lab(firemon.AddressStageOriginal, first, permit("fallback", "", "", "", ""))
				cfg.Applications = firemon.ServiceBook{
					"https": {firemon.PortEntry(traffic.ProtocolTCP, portOf(443))},
					"ssh":   {firemon.PortEntry(traffic.ProtocolTCP, portOf(22))},
				}
				checkInference(t, engine(t, cfg), probes, first.Conditions)
			}
		})
	}
}

func inferenceProbes(t *testing.T) []query.Request {
	t.Helper()
	const domain = "cdn.example.com"
	base := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
	var probes []query.Request
	for _, service := range []string{"tcp/443", "tcp/22", "tcp/9987"} {
		base.Service = svc(t, service)
		for _, users := range [][]string{nil, {"ops"}, {"other"}} {
			for _, cats := range [][]string{nil, {"news"}, {"other"}} {
				base.Users, base.URLCategories = users, cats
				other := base
				other.Dst = addrs(t, "172.16.0.11")
				symbolic := base.ForDestinationDomain(domain, traffic.AddressSet{})
				resolved := symbolic
				resolved.Resolved = map[string][]netip.Addr{domain: {netip.MustParseAddr("172.16.0.10")}}
				for _, q := range []query.Request{base, other, symbolic, resolved} {
					probes = append(probes, q)
					if service == "tcp/443" {
						q.Applications = []string{"https"}
						probes = append(probes, q)
					}
				}
			}
		}
	}
	return probes
}

func checkInference(t *testing.T, e *query.Engine, probes []query.Request, conditions []firemon.Condition) {
	t.Helper()
	for _, q := range probes {
		q.Strict = true
		strict, err := e.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		q.Strict = false
		inferred, err := e.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		if strict.Verdict != query.VerdictIndeterminate && strict.Verdict != inferred.Verdict {
			t.Fatalf("strict %s, inferred %s for %+v with %v", strict.Verdict, inferred.Verdict, q, conditions)
		}
		if strict.Verdict == query.VerdictIndeterminate && inferred.Verdict == query.VerdictAllowed &&
			!slices.ContainsFunc(inferred.Paths, hasPremise) {
			t.Fatalf("allowed without a premise for %+v with %v", q, conditions)
		}
	}
}

func hasPremise(p query.Path) bool {
	return p.AppDecisive || slices.ContainsFunc(p.Decisions, func(d query.Decision) bool { return len(d.Assumed) != 0 })
}
