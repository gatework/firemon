package hillstone_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

// accuracyConf is a site edge with the rule shapes found in production
// configurations: a rule left with only an action, an action-less rule, a
// service list with a name the book lacks, and an exclusion-only object.
const accuracyConf = `zone "inside"
exit
zone "outside"
exit
zone "l2-a" l2
exit
interface ethernet0/1
  zone  "inside"
  ip address 10.0.0.1 255.255.0.0
exit
interface ethernet0/2
  zone  "outside"
  ip address 203.0.113.2 255.255.255.252
exit
interface ethernet0/3
  zone  "l2-a"
exit
address "blocked-hosts"
  ip 10.0.3.0/24
exit
address "public"
  exclude ip 10.0.0.0/8
  exclude ip 192.168.0.0/16
exit
ip vrouter "trust-vr"
  ip route 0.0.0.0/0 203.0.113.1
exit
rule id 6
  action permit
exit
rule id 50
exit
rule id 3
  action deny
  src-addr "blocked-hosts"
  dst-addr "Any"
  service "Any"
exit
rule id 7
  action deny
  src-addr "Any"
  dst-addr "public"
  service "MODEL-PORTS"
  service "HTTPS"
exit
rule id 1
  action permit
  src-addr "Any"
  dst-addr "Any"
  service "Any"
exit
`

func accuracyEngine(t *testing.T) (*firemon.Firewall, *query.Engine) {
	t.Helper()
	fw := compileText(t, accuracyConf)
	return fw, query.New(fw, query.Options{Now: func() time.Time { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }})
}

func decidingRule(t *testing.T, e *query.Engine, src, dst string, port uint16) (string, query.Outcome, int) {
	t.Helper()
	s, _ := traffic.ParseAddressSet(src)
	d, _ := traffic.ParseAddressSet(dst)
	res, err := e.Query(query.Request{Src: s, Dst: d, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(port))})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Paths) != 1 || len(res.Paths[0].Decisions) != 1 {
		t.Fatalf("want one decision: %+v", res.Paths)
	}
	d0 := res.Paths[0].Decisions[0]
	id := "(default)"
	if d0.Rule != nil {
		id = d0.Rule.ID()
	}
	return id, d0.Outcome, len(d0.Possible)
}

func TestInlineServiceUnknownIsPresent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, entries string
		https         query.Verdict
	}{
		{"unknown only", "service-rule new-protocol 82", query.VerdictIndeterminate},
		{"mixed", "service-rule tcp dst-port 443\n  service-rule tcp new-option 82", query.VerdictDenied},
		{"trailing qualifier", "service-rule protocol 6 unknown-option", query.VerdictIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := strings.Replace(accuracyConf, `service "MODEL-PORTS"`+"\n  "+`service "HTTPS"`, tc.entries, 1)
			fw := compileText(t, text)
			r, ok := fw.Rule("7")
			if !ok || r.Ignored() || r.Decidable() || !r.Bound().Service.IsAny() {
				t.Fatalf("unsupported service was ignored or bounded too narrowly: %+v", r)
			}
			src, _ := traffic.ParseAddressSet("10.0.9.9")
			dst, _ := traffic.ParseAddressSet("203.0.113.208")
			e := query.New(fw, query.Options{})
			for port, want := range map[uint16]query.Verdict{443: tc.https, 80: query.VerdictIndeterminate} {
				res, err := e.Query(query.Request{Src: src, Dst: dst, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(port)), Strict: true})
				if err != nil || res.Verdict != want {
					t.Fatalf("port %d: want %s, got %+v, %v", port, want, res, err)
				}
			}
		})
	}
}

func TestUnreadForwardingBlocksEvaluation(t *testing.T) {
	t.Parallel()
	const route = "ip route 0.0.0.0/0 203.0.113.1"
	base := compileText(t, accuracyConf)
	for _, line := range []string{"dnatrule id 1 unsupported", "snatrule id 3 unsupported", "bnatrule id 5 unsupported", "ip route invalid", "ip route 172.31.0.0/16"} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()
			fw := compileText(t, strings.Replace(accuracyConf, route, route+"\n  "+line, 1))
			if gaps := fw.EvaluationGaps(); len(gaps) != 1 || gaps[0].Impact != firemon.DiagnosticForwarding || fw.Fingerprint() == base.Fingerprint() {
				t.Fatalf("missing forwarding evidence: %+v", gaps)
			}
			src, _ := traffic.ParseAddressSet("10.0.9.9")
			dst, _ := traffic.ParseAddressSet("203.0.113.208")
			res, err := query.New(fw, query.Options{}).Query(query.Request{Src: src, Dst: dst, Service: traffic.AnyService(), Strict: true})
			if err != nil || res.Verdict != query.VerdictIndeterminate || len(res.ConfigurationGaps) != 1 {
				t.Fatalf("incomplete forwarding view: %+v, %v", res, err)
			}
		})
	}
}

func TestUnknownSelectorsKeepEarlierDenyPossible(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, before, after string }{
		{"source list", "src-addr \"blocked-hosts\"", "src-addr \"blocked-hosts\"\n  src-ip invalid"},
		{"destination list", "dst-addr \"Any\"", "dst-ip 198.51.100.10\n  dst-range broken member"},
		{"rule header", "rule id 3", "rule unsupported 3"},
		{"empty zone", "rule id 3", "rule id 3\n  src-zone"},
		{"interface prefix", "ip address 10.0.0.1 255.255.0.0", "ip address 10.0.0.1 255.255.0.0\n  ip address invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := strings.Replace(accuracyConf, tc.before, tc.after, 1)
			raw = strings.Replace(raw, "service \"MODEL-PORTS\"", "service \"HTTPS\"", 1)
			fw := compileText(t, raw)
			source := "10.0.3.5"
			if tc.name == "source list" || tc.name == "interface prefix" {
				source = "10.0.9.9"
			}
			src, _ := traffic.ParseAddressSet(source)
			dst, _ := traffic.ParseAddressSet("203.0.113.208")
			result, err := query.New(fw, query.Options{}).Query(query.Request{
				Src: src, Dst: dst, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(80)), Strict: true,
			})
			if err != nil || result.Verdict != query.VerdictIndeterminate {
				t.Fatalf("unread selector: %v, %v", result.Verdict, err)
			}
		})
	}
}

func TestMalformedAttributeCannotDecideAccess(t *testing.T) {
	t.Parallel()
	for _, attr := range []string{"schedule", "service", "application", "user", "role", "usergroup", "domain-book", "disable invalid", "no", "no unknown-filter 2"} {
		t.Run(attr, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct{ header, src string }{
				{"rule id 3\n  action deny", "10.0.3.5"},
				{"rule id 1\n  action permit", "10.0.9.9"},
			} {
				text := strings.Replace(accuracyConf, tc.header, tc.header+"\n  "+attr, 1)
				text = strings.Replace(text, "service \"MODEL-PORTS\"", "service \"HTTPS\"", 1)
				e := query.New(compileText(t, text), query.Options{})
				src, _ := traffic.ParseAddressSet(tc.src)
				dst, _ := traffic.ParseAddressSet("203.0.113.208")
				for _, strict := range []bool{true, false} {
					res, err := e.Query(query.Request{Src: src, Dst: dst, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(80)), Strict: strict})
					if err != nil || res.Verdict != query.VerdictIndeterminate {
						t.Errorf("src %s strict=%t: got %v, %v", tc.src, strict, res.Verdict, err)
					}
				}
			}
		})
	}
}

func TestV1_IncompleteRulesNeverMatch(t *testing.T) {
	t.Parallel()
	fw, e := accuracyEngine(t)
	for _, id := range []string{"6", "50"} {
		r, _ := fw.Rule(id)
		if r.Spec().Incomplete == "" || !r.Ignored() {
			t.Errorf("rule %s must be incomplete and ignored: %+v", id, r.Spec())
		}
	}
	if id, o, _ := decidingRule(t, e, "10.0.3.5", "203.0.113.208", 80); id != "3" || o != query.OutcomeDeny {
		t.Fatalf("an action-only rule above must not permit: decided by %s %s", id, o)
	}
}

func TestV3_CertainPartOfUndecidableRuleDecides(t *testing.T) {
	t.Parallel()
	fw, e := accuracyEngine(t)
	r, _ := fw.Rule("7")
	if r.Decidable() {
		t.Fatal("rule 7 names an unknown service")
	}
	if _, ok := r.Certain(); !ok {
		t.Fatal("an unknown service in a list can only add to the match")
	}
	if id, o, possible := decidingRule(t, e, "10.0.9.9", "203.0.113.208", 443); id != "7" || o != query.OutcomeDeny || possible != 0 {
		t.Fatalf("HTTPS certainly matches rule 7: got %s %s (%d possible)", id, o, possible)
	}
	// Other ports may be MODEL-PORTS: rule 7 may deny them first.
	if id, o, possible := decidingRule(t, e, "10.0.9.9", "203.0.113.208", 8080); id != "1" || o != query.OutcomeUnknown || possible != 1 {
		t.Fatalf("tcp/8080 may be MODEL-PORTS: got %s %s (%d possible)", id, o, possible)
	}
}

func TestV5_ExclusionOnlyObjectIsEverythingElse(t *testing.T) {
	t.Parallel()
	fw, _ := accuracyEngine(t)
	set, ok := fw.Address("public")
	if !ok || !set.Contains(netip.MustParseAddr("203.0.113.208")) || set.Contains(netip.MustParseAddr("10.1.1.1")) {
		t.Fatalf("public = %s", set)
	}
}

func TestV7_TransparentInterfacesNeedZones(t *testing.T) {
	t.Parallel()
	fw, e := accuracyEngine(t)
	if !fw.Bridges() {
		t.Fatal("ethernet0/3 is bound to a layer-2 zone")
	}
	s, _ := traffic.ParseAddressSet("10.0.9.9")
	res, err := e.Query(query.Request{Src: s, Dst: s, Service: traffic.AnyService()})
	if err != nil || !res.ZonesNeeded {
		t.Fatalf("zones needed: %v %v", res, err)
	}
}

func TestV6_ComplementaryPolicyRouteBranchesFold(t *testing.T) {
	t.Parallel()
	conf := natOrderConf + `pbr-policy "inside-pbr" vrouter "trust-vr"
  match id 9
    src-addr "vip-users"
    dst-addr "Any"
    service "Any"
    nexthop 198.51.100.254
  exit
exit
`
	cfg := mustParse(t, hillstone.Options{}, conf)
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := query.New(fw, query.Options{})
	res := ask(t, e, "10.0.5.7", "203.0.113.208")
	if len(res.Paths) != 1 || len(res.Paths[0].Conditions) != 0 || res.Paths[0].To != "inet" {
		t.Fatalf("both branches of entry 8 reach inet for vip-users: %+v", res.Paths)
	}
}

func TestUnparsedTimeDoesNotSkipEarlierDeny(t *testing.T) {
	t.Parallel()
	prefix, _, _ := strings.Cut(accuracyConf, "rule id 6")
	for _, attr := range []string{"schedule night", "start-time 12/31/2099 invalid"} {
		raw := prefix + `schedule "night"
  future-period weekdays 08:00 to 12:00
exit
rule id 1
  action deny
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  ` + attr + `
exit
rule id 2
  action permit
  src-addr "Any"
  dst-addr "Any"
  service "Any"
exit
`
		e := query.New(compileText(t, raw), query.Options{})
		_, outcome, _ := decidingRule(t, e, "10.0.3.4", "203.0.113.8", 443)
		if outcome != query.OutcomeUnknown {
			t.Errorf("invalid time condition %q, got %v", attr, outcome)
		}
	}
}
