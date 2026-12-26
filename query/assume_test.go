package query_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
)

// Rules by user and URL category are settled by the request's criteria, or
// taken not to match with the premise recorded (ADR 0017).
func TestConditions_Premises(t *testing.T) {
	t.Parallel()
	byUser := permit("ops", "", "", "", "")
	byUser.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, `user "ops"`, "ops")}
	byURL := deny("news", "", "", "", "")
	byURL.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionURLCategory, `url-category "news"`, "news")}
	cfg := lab(firemon.AddressStageOriginal, byURL, byUser)
	cfg.Applications = firemon.ServiceBook{
		"ssh":   {firemon.PortEntry(6, portOf(22))},
		"https": {firemon.PortEntry(6, portOf(443))},
	}
	base := query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "203.0.113.208")}
	tests := []struct {
		name        string
		service     string
		users, cats []string
		strict      bool
		want        query.Verdict
		conditional []string
	}{
		{"no user given: the user rule is taken not to match", "tcp/22", nil, nil, false, query.VerdictDenied, []string{"ops"}},
		{"a matching user permits", "tcp/22", []string{"OPS"}, nil, false, query.VerdictAllowed, nil},
		{"another user does not match", "tcp/22", []string{"dev"}, nil, false, query.VerdictDenied, nil},
		{"URL category: on web traffic it is a premise", "tcp/443", []string{"ops"}, nil, false, query.VerdictAllowed, []string{"news"}},
		{"URL category: a matching category denies", "tcp/443", []string{"ops"}, []string{"news"}, false, query.VerdictDenied, nil},
		{"strict: both stay possible", "tcp/22", nil, nil, true, query.VerdictIndeterminate, nil},
		{"strict: supplied user and category", "tcp/443", []string{"ops"}, []string{"blog"}, true, query.VerdictAllowed, nil},
		{"strict: supplied category denies before user", "tcp/443", nil, []string{"news"}, true, query.VerdictDenied, nil},
		{"supplied category takes priority over inferred traffic", "tcp/22", []string{"ops"}, []string{"news"}, false, query.VerdictDenied, nil},
		{"strict: explicit category on a nonstandard port", "tcp/22", []string{"ops"}, []string{"news"}, true, query.VerdictDenied, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := base
			req.Service, req.Users, req.URLCategories, req.Strict = svc(t, tt.service), tt.users, tt.cats, tt.strict
			res := queryOne(t, cfg, req)
			if res.Verdict != tt.want {
				t.Fatalf("got %s, want %s", res.Verdict, tt.want)
			}
			var got []string
			for _, p := range res.Paths {
				for _, d := range p.Decisions {
					for _, r := range d.Conditional() {
						got = append(got, r.ID())
					}
				}
			}
			if len(got) != len(tt.conditional) || (len(got) > 0 && got[0] != tt.conditional[0]) {
				t.Fatalf("conditional premises %v, want %v", got, tt.conditional)
			}
		})
	}
}

func TestConditions_LiteralAlongsideDomain(t *testing.T) {
	t.Parallel()
	user := firemon.Criterion(firemon.ConditionUser, "user ops", "ops")
	category := firemon.Criterion(firemon.ConditionURLCategory, "category news", "news")
	app := firemon.ApplicationCondition("https")
	for _, tc := range []struct {
		name       string
		conditions []firemon.Condition
		apps       []string
		wantStrict query.Verdict
	}{
		{"user", []firemon.Condition{user}, nil, query.VerdictDenied},
		{"category", []firemon.Condition{category}, nil, query.VerdictDenied},
		{"named application", []firemon.Condition{app}, []string{"https"}, query.VerdictDenied},
		{"all supplied", []firemon.Condition{app, user, category}, []string{"https"}, query.VerdictDenied},
		{"standard ports", []firemon.Condition{app}, nil, query.VerdictIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := deny("first", "", "", "", "172.16.0.10/32")
			r.Destination = append(r.Destination, firemon.NamedAddress("cdn"))
			r.Conditions, r.DefaultPorts = tc.conditions, len(firemon.ConditionValues(tc.conditions, firemon.ConditionApplication)) > 0
			cfg := lab(firemon.AddressStageOriginal, r, permit("rest", "", "", "", ""))
			cfg.Applications = firemon.ServiceBook{"https": {firemon.PortEntry(6, portOf(443))}}
			q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
			q.Users, q.URLCategories, q.Applications = []string{"ops"}, []string{"news"}, tc.apps
			for _, strict := range []bool{false, true} {
				q.Strict = strict
				got := queryOne(t, cfg, q)
				want := query.VerdictDenied
				if strict {
					want = tc.wantStrict
				}
				if got.Verdict != want || len(got.Paths[0].Decisions[0].Assumed) > 0 {
					t.Errorf("strict=%t: got %v, want %v without a domain assumption", strict, got.Verdict, want)
				}
				if got.Paths[0].AppDecisive != (!strict && tc.wantStrict == query.VerdictIndeterminate) {
					t.Errorf("strict=%t: unexpected application premise %t", strict, got.Paths[0].AppDecisive)
				}
			}
		})
	}
}

func TestConditions_DomainPremiseOnlyCoversRemainder(t *testing.T) {
	t.Parallel()
	r := deny("first", "", "", "", "172.16.0.10/32")
	r.Destination = append(r.Destination, firemon.NamedAddress("cdn"))
	r.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	cfg := lab(firemon.AddressStageOriginal, r, permit("rest", "", "", "", ""))
	q := req(t, "10.0.0.9", "172.16.0.10/31", "tcp/443")
	q.Users = []string{"ops"}
	got := queryOne(t, cfg, q)
	ds := got.Paths[0].Decisions
	if got.Verdict != query.VerdictPartial || len(ds) != 2 || ds[0].Outcome != query.OutcomeDeny || len(ds[0].Assumed) != 0 ||
		ds[1].Outcome != query.OutcomePermit || len(ds[1].Conditional()) != 1 || !ds[1].Space.Spaces()[0].Dst.Equal(addrs(t, "172.16.0.11")) {
		t.Fatalf("mixed target: %s %+v", got.Verdict, ds)
	}
	q.Strict = true
	if res := queryOne(t, cfg, q); res.Verdict != query.VerdictIndeterminate || len(res.Paths[0].Decisions[1].Assumed) != 0 {
		t.Fatalf("strict remainder: %s %+v", res.Verdict, res.Paths[0].Decisions)
	}
	q.Users = []string{"guest"}
	if res := queryOne(t, cfg, q); res.Verdict != query.VerdictAllowed || len(res.Paths[0].Decisions[0].Assumed) != 0 {
		t.Fatalf("strict mismatch: %s %+v", res.Verdict, res.Paths[0].Decisions)
	}
}

func TestConditions_NarrowingCriteriaRemainPossible(t *testing.T) {
	t.Parallel()
	first := deny("first", "", "", "", "172.16.0.10/32")
	first.Destination = append(first.Destination, firemon.NamedAddress("cdn"))
	first.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	negated, unknown, unread, separate := first, first, first, first
	negated.NegateDestination = true
	unknown.Source = []firemon.AddressRef{firemon.NamedAddress("unknown")}
	unread.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "unread")}
	separate.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionDomain, "domain-book sites", "sites")}
	for _, tc := range []struct {
		r    firemon.SecurityRuleSpec
		dst  string
		user string
	}{
		{negated, "172.16.0.11", "ops"},
		{unknown, "172.16.0.10", "ops"},
		{unread, "172.16.0.10", "ops"},
		{separate, "172.16.0.10", "ops"},
		{first, "172.16.0.10", ""},
	} {
		cfg := lab(firemon.AddressStageOriginal, tc.r, permit("rest", "", "", "", ""))
		q := req(t, "10.0.0.9", tc.dst, "tcp/443")
		q.Strict = true
		if tc.user != "" {
			q.Users = []string{tc.user}
		}
		if got := queryOne(t, cfg, q); got.Verdict != query.VerdictIndeterminate || len(got.Paths[0].Decisions[0].Assumed) != 0 {
			t.Errorf("strict: rule %+v gave %s", tc.r, got.Verdict)
		}
	}
}

// A rule its schedule keeps inactive at the instant evaluated is a premise:
// at night it would deny.
func TestConditions_SchedulePremise(t *testing.T) {
	t.Parallel()
	night := deny("night", "", "", "", "")
	night.Schedule = "nights"
	cfg := lab(firemon.AddressStageOriginal, night, permit("rest", "", "", "", ""))
	noon := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	res := queryOne(t, cfg, query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "203.0.113.208"), Service: svc(t, "tcp/22"), At: noon})
	if res.Verdict != query.VerdictAllowed {
		t.Fatalf("got %s", res.Verdict)
	}
	d := res.Paths[0].Decisions[0]
	if c := d.Conditional(); len(c) != 1 || c[0].ID() != "night" {
		t.Fatalf("premises %v", c)
	}
}
