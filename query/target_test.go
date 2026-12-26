package query_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func domainLab() *firemon.Config {
	cfg := lab(firemon.AddressStageOriginal,
		firemon.SecurityRuleSpec{ID: "web", Action: firemon.ActionPermit, Services: []string{"https"},
			Destination: []firemon.AddressRef{firemon.InlineAddress(firemon.FQDNEntry("*.example.com"))}},
		deny("block", "", "", "", "198.51.100.7/32"),
		permit("rest", "", "", "", ""))
	return cfg
}

func TestApplicationDefaultDoesNotDependOnDisabledRules(t *testing.T) {
	t.Parallel()
	first := permit("standard", "", "", "", "")
	first.DefaultPorts = true
	cfg := lab(firemon.AddressStageOriginal, first, deny("fallback", "", "", "", ""))
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, portOf(22))}}
	ignored := deny("disabled", "", "", "", "")
	ignored.Disabled = true
	ignored.Conditions = []firemon.Condition{firemon.ApplicationCondition("ssh")}
	for _, tc := range []struct {
		name   string
		strict bool
		want   query.Verdict
	}{
		{"standard ports with premise", false, query.VerdictAllowed},
		{"unidentified in strict mode", true, query.VerdictIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := cfg.Clone()
			r := req(t, "10.0.0.9", "172.16.0.10", "tcp/22")
			r.Strict = tc.strict
			for range 2 {
				got := queryOne(t, c, r)
				if got.Verdict != tc.want || got.Paths[0].AppDecisive == tc.strict {
					t.Fatalf("with %d rules, got %v, want %s", len(c.Rules), got, tc.want)
				}
				c.Rules = append(c.Rules, ignored)
			}
		})
	}
}

func TestDomainTarget_MatchesByName(t *testing.T) {
	t.Parallel()
	res := queryOne(t, domainLab(), query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"a.example.com"}, Service: svc(t, "tcp/443")})
	if res.Verdict != query.VerdictAllowed || res.Paths[0].Domain != "a.example.com" || res.Paths[0].To != "untrust" {
		t.Fatalf("got %s %+v", res.Verdict, res.Paths)
	}
}

func TestDomainTarget_NoDefaultRoute(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("rest", "", "", "", ""))
	cfg.Routes = cfg.Routes[1:]
	q := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"other.test", "missing.test"}, Service: svc(t, "tcp/443"), Applications: []string{"app-a", "app-b"}}
	for _, mixed := range []bool{false, true} {
		if mixed {
			q.Dst = addrs(t, "172.16.0.10")
		}
		for _, strict := range []bool{false, true} {
			q.Strict = strict
			got := queryOne(t, cfg, q)
			if got.Verdict != query.VerdictIndeterminate || got.Incomplete || !got.Unrouted.IsEmpty() || !slices.Equal(got.UnlocatedDomains, q.DstDomains) {
				t.Errorf("mixed=%v strict=%v: got %s, unplaced %v, unrouted %s", mixed, strict, got.Verdict, got.UnlocatedDomains, got.Unrouted)
			}
		}
	}
	q.Resolved = map[string][]netip.Addr{"other.test": {netip.MustParseAddr("172.16.0.10")}}
	if got := queryOne(t, cfg, q); got.Verdict != query.VerdictIndeterminate || !slices.Equal(got.UnlocatedDomains, []string{"missing.test"}) {
		t.Fatalf("partial DNS: got %s, unplaced %v", got.Verdict, got.UnlocatedDomains)
	}
	q.ToZone = "dmz"
	if got := queryOne(t, cfg, q); got.Verdict != query.VerdictAllowed || len(got.UnlocatedDomains) != 0 {
		t.Fatalf("explicit zone: got %s, unplaced %v", got.Verdict, got.UnlocatedDomains)
	}
}

func TestRequiredDNSDoesNotFallBackToDefaultRoute(t *testing.T) {
	t.Parallel()
	q := query.Request{
		Src: addrs(t, "10.0.0.9"), Service: svc(t, "tcp/443"),
		DstDomains:             []string{"known.example.com", "missing.example.com", "*.example.com"},
		Resolved:               map[string][]netip.Addr{"known.example.com": {netip.MustParseAddr("203.0.113.9")}},
		RequireResolvedDomains: true,
	}
	got := queryOne(t, domainLab(), q)
	if got.Verdict != query.VerdictIndeterminate || !slices.Equal(got.UnlocatedDomains, []string{"missing.example.com"}) || len(got.Paths) != 2 {
		t.Fatalf("verdict %s, missing %v, paths %d", got.Verdict, got.UnlocatedDomains, len(got.Paths))
	}
}

func TestDomainTarget_RejectsPartialAnswer(t *testing.T) {
	t.Parallel()
	const name = "known.example.com"
	for _, tc := range []struct {
		name     string
		bad      netip.Addr
		required bool
	}{
		{"invalid", netip.Addr{}, true},
		{"supplied", netip.Addr{}, false},
		{"interface scoped", netip.MustParseAddr("fe80::1%eth0"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := query.Request{
				Src: addrs(t, "10.0.0.9"), Service: svc(t, "tcp/443"), DstDomains: []string{name},
				Resolved:               map[string][]netip.Addr{name: {netip.MustParseAddr("203.0.113.9"), tc.bad}},
				RequireResolvedDomains: tc.required,
			}
			got := queryOne(t, domainLab(), q)
			if got.Verdict != query.VerdictIndeterminate || !slices.Equal(got.UnlocatedDomains, q.DstDomains) ||
				len(got.Paths) != 0 || !q.DomainAddresses(name).IsEmpty() {
				t.Errorf("verdict %s, missing %v, paths %d", got.Verdict, got.UnlocatedDomains, len(got.Paths))
			}
		})
	}
}

func TestDomainTarget_AddressRulesNeedResolution(t *testing.T) {
	t.Parallel()
	cfg := domainLab()
	unresolved := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"other.test"}, Service: svc(t, "tcp/443")}
	if res := queryOne(t, cfg, unresolved); res.Verdict != query.VerdictIndeterminate {
		t.Fatalf("an address-only deny may match an unresolved name: %s", res.Verdict)
	}
	resolved := unresolved
	resolved.Resolved = map[string][]netip.Addr{"other.test": {netip.MustParseAddr("198.51.100.7")}}
	if res := queryOne(t, cfg, resolved); res.Verdict != query.VerdictDenied || !res.Paths[0].DomainResolved {
		t.Fatalf("a resolved name is matched by address: %s", res.Verdict)
	}
}

func TestDomainTarget_RoutesAndTranslatesBeforePolicy(t *testing.T) {
	t.Parallel()
	const domain = "service.example.invalid"
	for _, tc := range []struct {
		name      string
		natDst    string
		twoExits  bool
		want      query.Verdict
		wantPaths int
	}{
		{"all default destinations translated", "0.0.0.0/0", false, query.VerdictDenied, 1},
		{"some default destinations translated", "198.51.100.9/32", false, query.VerdictIndeterminate, 1},
		{"destination on a more specific route", "172.16.0.7/32", false, query.VerdictAllowed, 1},
		{"two equal default exits", "", true, query.VerdictIndeterminate, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := lab(firemon.AddressStageOriginal, permit("outside", "trust", "untrust", "", ""))
			if tc.natDst != "" {
				cfg.NATRules = []firemon.NATRuleSpec{{ID: "redirect", To: []string{"untrust"}, Destination: []firemon.AddressRef{inline(tc.natDst)},
					TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.8/32")}}}}
			}
			if tc.twoExits {
				cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("0.0.0.0/0"), Interface: "e2"})
			}
			for _, strict := range []bool{false, true} {
				req := query.Request{Src: addrs(t, "10.0.0.4"), DstDomains: []string{domain}, Service: svc(t, "tcp/443"), Strict: strict}
				res := queryOne(t, cfg, req)
				if res.Verdict != tc.want || len(res.Paths) != tc.wantPaths {
					t.Fatalf("strict=%v: %s with %d paths", strict, res.Verdict, len(res.Paths))
				}
				for _, p := range res.Paths {
					if p.Domain != domain || p.DomainResolved || p.Original.Dst.Overlaps(traffic.NewAddressSet(prefix("172.16.0.0/24"))) {
						t.Fatalf("DNS evidence: %+v", p)
					}
				}
				if p := res.Paths[0]; tc.want == query.VerdictDenied && (p.DestinationNAT == nil || p.To != "dmz") ||
					tc.want == query.VerdictIndeterminate && !tc.twoExits && len(p.NATUncertain) == 0 {
					t.Fatalf("NAT evidence: %+v", p)
				}
			}
		})
	}
}

func TestDomainTarget_ObjectMembership(t *testing.T) {
	t.Parallel()
	cfg := domainLab()
	excluded := firemon.HostEntry(netip.MustParseAddr("198.51.100.7"))
	excluded.Exclude = true
	cfg.Addresses = append(cfg.Addresses, firemon.Address{Name: "sites", Entries: []firemon.AddressEntry{firemon.FQDNEntry("*.example.com")}})
	cfg.AddressGroups = append(cfg.AddressGroups, firemon.AddressGroup{Name: "filtered", Members: []string{"sites"}, Entries: []firemon.AddressEntry{excluded}})
	cfg.Rules = []firemon.SecurityRuleSpec{
		{ID: "filtered", Action: firemon.ActionDeny, Destination: []firemon.AddressRef{firemon.NamedAddress("filtered")}},
		permit("rest", "", "", "", ""),
	}
	for _, tc := range []struct {
		name, domain, address string
		want                  query.Verdict
	}{
		{"excluded answer", "www.example.com", "198.51.100.7", query.VerdictAllowed},
		{"included answer", "www.example.com", "198.51.100.8", query.VerdictDenied},
		{"missing DNS", "www.example.com", "", query.VerdictIndeterminate},
		{"partially matching wildcard", "*.com", "198.51.100.8", query.VerdictIndeterminate},
		{"wildcard outside group", "*.example.net", "", query.VerdictAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{tc.domain}, Service: svc(t, "tcp/443")}
			if tc.address != "" {
				req.Resolved = map[string][]netip.Addr{tc.domain: {netip.MustParseAddr(tc.address)}}
			}
			for _, strict := range []bool{true, false} {
				req.Strict = strict
				if got := queryOne(t, cfg, req).Verdict; got != tc.want {
					t.Fatalf("strict=%v: got %s, want %s", strict, got, tc.want)
				}
			}
		})
	}
}

func TestApplicationTarget(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal,
		firemon.SecurityRuleSpec{ID: "ssh", Action: firemon.ActionPermit, Conditions: []firemon.Condition{firemon.ApplicationCondition("SSH")}, DefaultPorts: true})
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, portOf(22))}}
	tests := []struct {
		name string
		req  query.Request
		want query.Verdict
	}{
		{"named application on its default port", query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "any"), Applications: []string{"ssh"}}, query.VerdictAllowed},
		{"other application is not matched", query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "any"), Applications: []string{"ms-rdp"}}, query.VerdictDenied},
		{"strict: no application named stays undecided", query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/22"), Strict: true}, query.VerdictIndeterminate},
		{"tcp/22 is taken to be SSH", query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/22")}, query.VerdictAllowed},
		{"a port without a standard application is not SSH", query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/2222")}, query.VerdictDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := queryOne(t, cfg, tt.req).Verdict; got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestApplicationDefaultWithUserAndExplicitService(t *testing.T) {
	t.Parallel()
	r := firemon.SecurityRuleSpec{ID: "app-user", Action: firemon.ActionPermit, DefaultPorts: true, Services: []string{"https"},
		Conditions: []firemon.Condition{firemon.ApplicationCondition("ssh", "uncatalogued"), firemon.Criterion(firemon.ConditionUser, "source-user ops", "ops")}}
	cfg := lab(firemon.AddressStageOriginal, r, deny("rest", "", "", "", ""))
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, portOf(22))}}
	for _, tc := range []struct {
		app, user, svc string
		want           query.Verdict
	}{
		{"ssh", "ops", "tcp/22", query.VerdictAllowed},
		{"ssh", "ops", "tcp/443", query.VerdictAllowed},
		{"ssh", "ops", "tcp/8443", query.VerdictDenied},
		{"ssh", "guest", "tcp/22", query.VerdictDenied},
		{"uncatalogued", "ops", "tcp/8443", query.VerdictIndeterminate},
	} {
		req := query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, tc.svc), Applications: []string{tc.app}, Users: []string{tc.user}}
		if got := queryOne(t, cfg, req).Verdict; got != tc.want {
			t.Errorf("%s %s %s: got %s, want %s", tc.app, tc.user, tc.svc, got, tc.want)
		}
	}
}

// An application's standard ports constrain a port-only query when the rule
// explicitly uses application-default.
func TestApplicationRule_StandardPorts(t *testing.T) {
	t.Parallel()
	req := func(s string) query.Request {
		return query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, s)}
	}
	tests := []struct {
		name    string
		rules   []string
		service string
		want    query.Verdict
		noted   bool
		strict  bool
	}{
		// Strict: application rules stay possible matches (ADR 0016).
		{"service any permits application identification on another port", []string{"no-ssh", "rest"}, "tcp/12345", query.VerdictIndeterminate, false, true},
		{"application-default excludes other ports", []string{"default-ssh", "rest"}, "tcp/12345", query.VerdictAllowed, true, true},
		{"application-default on its port still needs identification", []string{"default-ssh", "rest"}, "tcp/22", query.VerdictIndeterminate, false, true},
		{"on its port it may match", []string{"no-ssh", "rest"}, "tcp/22", query.VerdictIndeterminate, false, true},
		{"a rule with its own service is not narrowed", []string{"web-8080", "rest"}, "tcp/8080", query.VerdictIndeterminate, false, true},
		{"an application without known ports may match any port", []string{"unknown-app", "rest"}, "tcp/12345", query.VerdictAllowed, false, true},
		{"an unknown application may still change the outcome", []string{"unknown-app", "no-ssh"}, "tcp/12345", query.VerdictIndeterminate, false, true},
		{"incomplete default port book leaves rule possible", []string{"some-unknown", "rest"}, "tcp/12345", query.VerdictIndeterminate, false, true},
		// Inferred (ADR 0017): the traffic is the standard application of its port.
		{"inferred: SSH deny does not match an unidentified port", []string{"no-ssh", "rest"}, "tcp/12345", query.VerdictAllowed, false, false},
		{"inferred: SSH deny matches tcp/22", []string{"no-ssh", "rest"}, "tcp/22", query.VerdictDenied, false, false},
		{"inferred: application-default SSH deny matches tcp/22", []string{"default-ssh", "rest"}, "tcp/22", query.VerdictDenied, false, false},
		{"inferred: HTTP rule on its own service does not match other traffic", []string{"web-8080", "rest"}, "tcp/8080", query.VerdictAllowed, false, false},
		{"inferred: an unknown application may use an unclaimed port", []string{"unknown-app", "no-ssh"}, "tcp/12345", query.VerdictIndeterminate, false, false},
		{"inferred: an unknown application does not claim a standard port", []string{"unknown-app", "no-ssh"}, "tcp/22", query.VerdictDenied, false, false},
	}
	all := lab(firemon.AddressStageOriginal,
		firemon.SecurityRuleSpec{ID: "no-ssh", Action: firemon.ActionDeny, Conditions: []firemon.Condition{firemon.ApplicationCondition("SSH")}},
		firemon.SecurityRuleSpec{ID: "default-ssh", Action: firemon.ActionDeny, Conditions: []firemon.Condition{firemon.ApplicationCondition("SSH")}, DefaultPorts: true},
		firemon.SecurityRuleSpec{ID: "some-unknown", Action: firemon.ActionDeny, Conditions: []firemon.Condition{firemon.ApplicationCondition("SSH", "Acme")}, DefaultPorts: true},
		firemon.SecurityRuleSpec{ID: "web-8080", Action: firemon.ActionDeny, Conditions: []firemon.Condition{firemon.ApplicationCondition("HTTP")}, Services: []string{"tcp-8080"}},
		firemon.SecurityRuleSpec{ID: "unknown-app", Action: firemon.ActionPermit, Conditions: []firemon.Condition{firemon.ApplicationCondition("Acme")}},
		permit("rest", "", "", "", ""))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := *all
			c.Rules = nil
			for _, id := range tt.rules {
				for _, r := range all.Rules {
					if r.ID == id {
						c.Rules = append(c.Rules, r)
					}
				}
			}
			c.Services = append(c.Services, firemon.Service{Name: "tcp-8080", Entries: []firemon.ServiceEntry{firemon.PortEntry(6, portOf(8080))}})
			c.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, portOf(22))}, "http": {firemon.PortEntry(6, portOf(80))}}
			r := req(tt.service)
			r.Strict = tt.strict
			res := queryOne(t, &c, r)
			if res.Verdict != tt.want {
				t.Fatalf("got %s, want %s", res.Verdict, tt.want)
			}
			if noted := len(res.Paths[0].AppPorts) > 0; noted != tt.noted {
				t.Fatalf("assumption recorded %v, want %v", noted, tt.noted)
			}
		})
	}
}

func TestDomainExcludesUnrelatedRuleBeforeIdentityPremise(t *testing.T) {
	cfg := domainLab()
	other := cfg.Rules[0]
	other.ID, other.Action = "other", firemon.ActionDeny
	other.Destination = []firemon.AddressRef{firemon.InlineAddress(firemon.FQDNEntry("other.invalid"))}
	other.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	cfg.Rules = append([]firemon.SecurityRuleSpec{other}, cfg.Rules...)
	req := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"a.example.com"}, Service: svc(t, "tcp/443")}
	res := queryOne(t, cfg, req)
	for _, p := range res.Paths {
		for _, d := range p.Decisions {
			if d.Rule == nil || d.Rule.ID() != "web" || len(d.Assumed)+len(d.Possible) > 0 {
				t.Fatalf("unrelated domain affected first match: %+v", d)
			}
		}
	}
}

func TestEarlierDenyWinsOverExplicitDomainPermit(t *testing.T) {
	t.Parallel()
	cfg := domainLab()
	cfg.Rules = append([]firemon.SecurityRuleSpec{deny("first", "", "", "", "")}, cfg.Rules...)
	req := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"a.example.com"}, Service: svc(t, "tcp/443")}
	res := queryOne(t, cfg, req)
	if res.Verdict != query.VerdictDenied || len(res.Paths) != 1 || len(res.Paths[0].Decisions) != 1 || res.Paths[0].Decisions[0].Rule.ID() != "first" {
		t.Fatalf("earlier deny was bypassed: %+v", res)
	}
}

func TestDomainPermitAfterUserDenyNeedsIdentity(t *testing.T) {
	cfg := domainLab()
	before := deny("restricted", "", "", "", "")
	before.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	cfg.Rules = append([]firemon.SecurityRuleSpec{before}, cfg.Rules...)
	req := query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"a.example.com"}, Service: svc(t, "tcp/443")}
	res := queryOne(t, cfg, req)
	if res.Verdict != query.VerdictIndeterminate || len(res.Paths[0].Decisions[0].Deciders()) != 1 {
		t.Fatalf("preceding user deny requires identity, got %v", res.Verdict)
	}
	req.Users = []string{"ops"}
	if res := queryOne(t, cfg, req); res.Verdict != query.VerdictDenied {
		t.Fatalf("expected deny, got %v", res.Verdict)
	}
	req.Users = []string{"other"}
	if res := queryOne(t, cfg, req); res.Verdict != query.VerdictAllowed {
		t.Fatalf("expected permit, got %v", res.Verdict)
	}
}

func TestClientDNSCanonicalNamesAndCollisions(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, deny("internal", "", "dmz", "", ""), permit("outbound", "", "untrust", "", ""))
	e := engine(t, cfg)
	const target = "API.Example.Test."
	inside := netip.MustParseAddr("172.16.0.10")
	mapped := netip.MustParseAddr("::ffff:172.16.0.10")
	outside := netip.MustParseAddr("198.51.100.4")
	for _, tc := range []struct {
		name    string
		answers map[string][]netip.Addr
		want    query.Verdict
	}{
		{"canonical key", map[string][]netip.Addr{"api.example.test": {inside}}, query.VerdictDenied},
		{"equal answer sets", map[string][]netip.Addr{target: {inside, outside}, "api.example.test": {outside, mapped, inside}}, query.VerdictPartial},
		{"conflict", map[string][]netip.Addr{target: {outside}, "api.example.test": {inside}}, query.VerdictIndeterminate},
		{"invalid duplicate", map[string][]netip.Addr{target: {outside}, "api.example.test": {{}}}, query.VerdictIndeterminate},
		{"empty duplicate", map[string][]netip.Addr{target: {outside}, "api.example.test": nil}, query.VerdictIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, required := range []bool{true, false} {
				q := query.Request{
					Src: addrs(t, "10.0.0.9"), Service: svc(t, "tcp/443"), DstDomains: []string{target}, Resolved: tc.answers,
					RequireResolvedDomains: required, Strict: true,
				}
				res, err := e.Query(q)
				if err != nil || res.Verdict != tc.want {
					t.Fatalf("required=%v got %v, %v, want %v", required, res.Verdict, err, tc.want)
				}
				invalid := tc.want == query.VerdictIndeterminate
				if q.MissingResolution(target) != invalid || q.DomainAddresses(target).IsEmpty() != invalid {
					t.Fatal("placement and evaluation disagree on the answer")
				}
				if invalid && (len(res.Paths) != 0 || !slices.Equal(res.UnlocatedDomains, q.DstDomains)) {
					t.Fatal("malformed or conflicting answer selected a path")
				}
			}
		})
	}
}

func TestExhaustedBudgetDoesNotPublishRacingDecisions(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("allow", "", "", "", ""))
	e := engine(t, cfg)
	q := query.Request{Src: addrs(t, "10.0.0.9"), Service: svc(t, "tcp/443"), DstDomains: []string{"a.test", "b.test"}}
	// One request, two steps per path and only one of two evaluations.
	res, err := e.QueryContext(query.WithWorkBudget(t.Context(), 6), q)
	if err != nil || !res.Incomplete || res.Verdict != query.VerdictIndeterminate || len(res.Paths) != 2 {
		t.Fatalf("expected two discovered paths with insufficient work: %+v, %v", res, err)
	}
	for _, p := range res.Paths {
		if !p.Incomplete || p.Verdict != query.VerdictIndeterminate || len(p.Decisions) != 1 || p.Decisions[0].Outcome != query.OutcomeUnknown || p.Decisions[0].Rule != nil {
			t.Fatalf("partial batch exposed a worker's result: %+v", p)
		}
	}
}

func TestUnknownForwardingInterfaceCannotEstablishAccess(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"missing", "mgmt", "wrong-router", "passive"} {
		cfg := lab(firemon.AddressStageOriginal, permit("allow", "", "", "", ""))
		cfg.Zones = append(cfg.Zones, firemon.Zone{Name: "tap", Mode: firemon.ZoneModeTap})
		cfg.Interfaces = append(cfg.Interfaces,
			firemon.Interface{Name: "mgmt", Zone: "dmz", Management: true},
			firemon.Interface{Name: "wrong-router", Zone: "dmz", VirtualRouter: "other"},
			firemon.Interface{Name: "passive", Zone: "tap"},
		)
		cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "route", ID: "1", Interface: name, VirtualRouter: "vr"}}
		cfg.PolicyBindings = []firemon.PolicyBinding{{Zone: "trust", Policy: "route"}}
		q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
		q.Strict = true
		if got := queryOne(t, cfg, q); got.Verdict != query.VerdictIndeterminate {
			t.Errorf("invalid policy route interface %q decided %v", name, got.Verdict)
		}
	}
}
