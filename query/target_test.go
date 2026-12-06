package query_test

import (
	"net/netip"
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

func TestDomainTarget_MatchesByName(t *testing.T) {
	t.Parallel()
	res := queryOne(t, domainLab(), query.Request{Src: addrs(t, "10.0.0.9"), DstDomains: []string{"a.example.com"}, Service: svc(t, "tcp/443")})
	if res.Verdict != query.VerdictAllowed || res.Paths[0].Domain != "a.example.com" || res.Paths[0].To != "untrust" {
		t.Fatalf("got %s %+v", res.Verdict, res.Paths)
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
		{"two equal default exits", "", true, query.VerdictPartial, 2},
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
					tc.want == query.VerdictIndeterminate && len(p.NATUncertain) == 0 {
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
