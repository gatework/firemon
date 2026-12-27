package migrate_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestBidirectionalNATAndExternalPolicyReadback(t *testing.T) {
	t.Parallel()
	const src = `set rulebase nat rules one-to-one source 10.0.0.1
set rulebase nat rules one-to-one destination any
set rulebase nat rules one-to-one service any
set rulebase nat rules one-to-one source-translation static-ip translated-address 192.0.2.1
set rulebase nat rules one-to-one source-translation static-ip bi-directional yes
set rulebase qos rules class1 destination any
`
	res, _, back := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, src, migrate.Mapping{})
	if got := item(res, migrate.ItemKindNAT, "one-to-one"); got.Fidelity != migrate.FidelityExact {
		t.Fatalf("unrestricted bidirectional mapping: %+v", got)
	}
	if got := item(res, migrate.ItemKindExternal, "qos class1"); got.Fidelity != migrate.FidelityUntranslatable {
		t.Fatalf("external policy, including one with no named object: %+v", got)
	}
	if !containsReview(res, migrate.ReviewExternalPolicy, "qos class1") {
		t.Fatalf("omitting an external traffic policy must require review: %+v", res.ReviewIssues)
	}
	internal, _ := traffic.ParseAddressSet("10.0.0.1")
	external, _ := traffic.ParseAddressSet("192.0.2.1")
	mappings := back.StaticMappings()
	if len(mappings) != 1 || !mappings[0].ToReal(external).Equal(internal) || !mappings[0].ToMapped(internal).Equal(external) {
		t.Fatal("both address translations must survive emitted command readback")
	}
	res, _, back = translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, src+"set rulebase nat rules one-to-one from internal\n", migrate.Mapping{})
	if got := item(res, migrate.ItemKindNAT, "one-to-one"); got.Fidelity != migrate.FidelityUntranslatable || !back.StaticMappings()[0].Spec().Disabled {
		t.Fatalf("the target cannot express the source zone restriction: %+v", got)
	}
	if !containsReview(res, migrate.ReviewNAT, "one-to-one") {
		t.Fatalf("losing an active bidirectional NAT must require review: %+v", res.ReviewIssues)
	}
}

func TestFidelityRequiresTheActualRenderedCommands(t *testing.T) {
	t.Parallel()
	source, err := platform(t, firemon.VendorHillstone).Parse(stoneConf)
	if err != nil {
		t.Fatal(err)
	}
	p := platform(t, firemon.VendorPaloAlto)
	target, err := p.MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	renders := 0
	target.Render = func(plan *design.Plan) (design.Script, error) {
		renders++
		script, err := p.Render(plan)
		for i, line := range script.Commands {
			if strings.Contains(line, "rules rule-5 action allow") {
				script.Commands[i] = strings.Replace(line, "action allow", "action deny", 1)
			}
		}
		return script, err
	}
	result, err := migrate.Translate(source, migrate.Mapping{}, target)
	if err != nil {
		t.Fatal(err)
	}
	if it := item(result, migrate.ItemKindRule, "5"); renders != 1 || it.Fidelity == migrate.FidelityExact || result.ReadbackFingerprint == "" {
		t.Fatalf("rendered %d times; changed rule: %+v", renders, it)
	}
	target.Parse = nil
	result, err = migrate.Translate(source, migrate.Mapping{}, target)
	if err != nil || result.Count(migrate.FidelityExact) != 0 || result.ReadbackIssue == "" {
		t.Fatalf("missing readback cannot establish fidelity: %v, %s", err, result.ReadbackIssue)
	}
}

func TestTranslationFlagsPolicyOnDifferentDNATStages(t *testing.T) {
	t.Parallel()
	const publish = `ip vrouter "trust-vr"
  dnatrule id 90 from address-book "Any" to ip 198.51.100.80/32 service "HTTPS" trans-to ip 192.0.2.7/32 port 443
exit
`
	res, _, _ := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stoneConf+publish, migrate.Mapping{})
	if it := item(res, migrate.ItemKindRule, "5"); it.Fidelity != migrate.FidelityApproximate || !strings.Contains(it.Reason, "policy stages") {
		t.Fatalf("matching the server's post-NAT address on StoneOS is different from matching it before NAT on PAN-OS: %+v", it)
	}
}

func TestTranslationOfMergedZones(t *testing.T) {
	t.Parallel()
	mapping := migrate.Mapping{Zones: map[string]string{"trust": "inside", "untrust": "inside"}}
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stoneConf, mapping)
	it := item(res, migrate.ItemKindRule, "5")
	if it.Fidelity != migrate.FidelityUntranslatable || !strings.Contains(it.Reason, "zone pairs") || len(it.Target) != 1 {
		t.Fatalf("source rule distinguished the mapped zones: %+v", it)
	}
	if r, ok := back.Rule(it.Target[0]); !ok || !r.Spec().Disabled {
		t.Fatal("a merged zone would admit a new traffic direction")
	}
	src, err := platform(t, firemon.VendorPaloAlto).Parse(panRegress)
	if err != nil {
		t.Fatal(err)
	}
	target, err := platform(t, firemon.VendorHillstone).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Translate(src, mapping, target); !errors.Is(err, migrate.ErrZoneMapping) {
		t.Fatalf("source defaults distinguish the merged zones: %v", err)
	}
}

// panRegress declares a service group before the group it contains, an
// address group with an undefined member, a rule on an undefined schedule
// and a source NAT to two addresses.
const panRegress = `set zone trust network layer3 ethernet1/2
set zone untrust network layer3 ethernet1/1
set network interface ethernet ethernet1/1 layer3 ip 203.0.113.2/30
set network interface ethernet ethernet1/2 layer3 ip 10.0.0.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set address web ip-netmask 192.0.2.10
set address-group dangling static [ web missing ]
set service tcp-8080 protocol tcp port 8080
set service-group outer members [ inner tcp-8080 ]
set service-group inner members [ service-https ]
set rulebase security rules nested from trust
set rulebase security rules nested to untrust
set rulebase security rules nested source any
set rulebase security rules nested destination web
set rulebase security rules nested service outer
set rulebase security rules nested application any
set rulebase security rules nested action allow
set rulebase security rules timed from trust
set rulebase security rules timed to untrust
set rulebase security rules timed source any
set rulebase security rules timed destination web
set rulebase security rules timed service service-https
set rulebase security rules timed application any
set rulebase security rules timed schedule nowhere
set rulebase security rules timed action allow
set rulebase nat rules pool from trust
set rulebase nat rules pool to untrust
set rulebase nat rules pool source any
set rulebase nat rules pool destination any
set rulebase nat rules pool service any
set rulebase nat rules pool source-translation dynamic-ip-and-port translated-address [ 198.51.100.1 198.51.100.2 ]
`

func TestTranslate_Regressions(t *testing.T) {
	t.Parallel()
	res, src, back := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, panRegress, migrate.Mapping{})
	for _, name := range []string{"inner", "outer"} {
		if it := item(res, migrate.ItemKindServiceGroup, name); it.Fidelity != migrate.FidelityExact {
			t.Errorf("service group %s, declared after its user, translates: %+v", name, it)
		}
	}
	nested := item(res, migrate.ItemKindRule, "nested")
	if nested.Fidelity != migrate.FidelityExact {
		t.Fatalf("rule on nested service groups: %+v", nested)
	}
	sameMatch(t, src, back, nested)
	if it := item(res, migrate.ItemKindAddressGroup, "dangling"); it.Fidelity != migrate.FidelityUntranslatable {
		t.Errorf("a group with an undefined member: %+v", it)
	}
	if it := item(res, migrate.ItemKindRule, "timed"); it.Fidelity != migrate.FidelityUntranslatable {
		t.Errorf("a rule on an undefined schedule would apply all the time: %+v", it)
	}
	if it := item(res, migrate.ItemKindNAT, "pool"); it.Fidelity != migrate.FidelityUntranslatable || len(it.Target) != 1 {
		t.Errorf("source NAT pool whose zone restrictions the target cannot keep: %+v", it)
	}
	if len(back.NATRules()) != 1 || !back.NATRules()[0].Spec().Disabled {
		t.Error("the NAT pool reads back disabled")
	}
}

func TestPolicyRoutingRoundTrip(t *testing.T) {
	t.Parallel()
	const stone = `zone "inside"
  bind pbr-policy "wan"
exit
zone "wan"
exit
interface ethernet0/1
  zone "inside"
  ip address 10.0.0.1/24
exit
interface ethernet0/2
  zone "wan"
  ip address 192.0.2.1/24
exit
pbr-policy "wan" vrouter "trust-vr"
  match id 7
    src-ip 10.0.0.8/32
    nexthop 192.0.2.8
  exit
  match id 2
    nexthop 192.0.2.9
  exit
exit
`
	const pan = `set zone inside network layer3 ethernet1/1
set zone wan network layer3 ethernet1/2
set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/2 layer3 ip 192.0.2.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set rulebase pbf rules first from zone inside
set rulebase pbf rules first source 10.0.0.8/32
set rulebase pbf rules first action forward egress-interface ethernet1/2
set rulebase pbf rules first action forward nexthop ip-address 192.0.2.8
set rulebase pbf rules second from zone inside
set rulebase pbf rules second source any
set rulebase pbf rules second action forward egress-interface ethernet1/2
set rulebase pbf rules second action forward nexthop ip-address 192.0.2.9
`
	for _, tc := range []struct {
		name     string
		text     string
		from, to firemon.Vendor
		ports    map[string]string
		bindings int
	}{
		{"StoneOS to PAN-OS", stone, firemon.VendorHillstone, firemon.VendorPaloAlto, map[string]string{"ethernet0/1": "ethernet1/1", "ethernet0/2": "ethernet1/2"}, 1},
		{"PAN-OS to StoneOS", pan, firemon.VendorPaloAlto, firemon.VendorHillstone, map[string]string{"ethernet1/1": "ethernet0/1", "ethernet1/2": "ethernet0/2"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, src, back := translate(t, tc.from, tc.to, tc.text, migrate.Mapping{Interfaces: tc.ports})
			counts := map[string]int{}
			for _, it := range res.Items {
				k := it.Kind.String()
				if k != "policy-route" && k != "policy-binding" {
					continue
				}
				if it.Fidelity != migrate.FidelityExact || len(it.Target) == 0 {
					t.Fatalf("unexpected fidelity: %+v", it)
				}
				counts[k]++
			}
			if counts["policy-route"] != 2 || counts["policy-binding"] != tc.bindings {
				t.Fatalf("policy source coverage %v", counts)
			}
			before, after := src.PolicyRoutesFor("inside", ""), back.PolicyRoutesFor("inside", "")
			if len(after) != len(before) || len(after) != 2 {
				t.Fatalf("ordered entries %d -> %d", len(before), len(after))
			}
			for i, p := range before {
				r := after[i]
				bi, bz := p.Egress()
				ai, az := r.Egress()
				if !p.Match().ContainsSpace(r.Match()) || !r.Match().ContainsSpace(p.Match()) || p.Spec().NextHop != r.Spec().NextHop || tc.ports[bi] != ai || bz != az {
					t.Errorf("entry %d: match or forwarding changed", i)
				}
			}
		})
	}
}

func TestPolicyBindingKeepsOnlyEntriesForItsIngress(t *testing.T) {
	t.Parallel()
	const pan = `set zone east network layer3 ethernet1/1
set zone west network layer3 ethernet1/2
set zone wan network layer3 ethernet1/3
set network interface ethernet ethernet1/3 layer3 ip 192.0.2.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ethernet1/3 ]
set rulebase pbf rules shared from zone [ east west ]
set rulebase pbf rules shared source 10.0.0.2
set rulebase pbf rules shared action forward egress-interface ethernet1/3
set rulebase pbf rules shared action forward nexthop ip-address 192.0.2.2
set rulebase pbf rules east-only from zone east
set rulebase pbf rules east-only source 10.0.0.3
set rulebase pbf rules east-only action forward egress-interface ethernet1/3
set rulebase pbf rules east-only action forward nexthop ip-address 192.0.2.3
set rulebase pbf rules timed from zone east
set rulebase pbf rules timed schedule work-hours
set rulebase pbf rules timed action forward egress-interface ethernet1/3
set rulebase pbf rules timed action forward nexthop ip-address 192.0.2.4
`
	res, src, back := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, pan, migrate.Mapping{})
	from, _ := traffic.ParseAddressSet("10.0.0.99")
	to, _ := traffic.ParseAddressSet("192.0.2.8")
	paths, err := query.New(src, query.Options{}).Query(query.Request{FromZone: "east", Src: from, Dst: to, Service: traffic.AnyService()})
	if err != nil {
		t.Fatal(err)
	}
	var taken, skipped bool
	for _, p := range paths.Paths {
		for _, cond := range p.Conditions {
			if cond.PolicyRoute == "timed/pbf" {
				taken = taken || cond.Matches
				skipped = skipped || !cond.Matches
			}
		}
	}
	if !taken || !skipped {
		t.Error("a source query must consider both outcomes of an unmodelled PBF schedule")
	}
	for _, tc := range []struct {
		policy, zone string
		want         int
	}{{"shared", "east", 2}, {"shared", "west", 1}, {"east-only", "east", 2}} {
		b := item(res, migrate.ItemKindPolicyBinding, tc.policy+"@"+tc.zone)
		entries := back.PolicyRoutesFor(tc.zone, "")
		if b.Fidelity != migrate.FidelityExact || len(b.Target) != 1 || len(entries) != tc.want {
			t.Errorf("binding %s: %+v, got %d forwarding entries", b.Source, b, len(entries))
			continue
		}
		source := src.PolicyRoutesFor(tc.zone, "")
		for i, e := range entries {
			if b.Target[0] != e.Spec().Policy+"@"+tc.zone || e.Spec().NextHop != source[i].Spec().NextHop {
				t.Errorf("binding %s: entry %d lost its ingress or precedence", b.Source, i)
			}
		}
	}
	for _, it := range res.Items {
		if (it.Kind == migrate.ItemKindPolicyRoute || it.Kind == migrate.ItemKindPolicyBinding) && strings.HasPrefix(it.Source, "timed") &&
			(it.Fidelity != migrate.FidelityUntranslatable || len(it.Target) != 0) {
			t.Errorf("a policy restricted to a schedule cannot forward all day: %+v", it)
		}
	}
}

func TestRuleInheritsNamedSchedulePrecision(t *testing.T) {
	t.Parallel()
	const stone = `zone "inside"
exit
zone "outside"
exit
schedule "shift"
  periodic daily 08:00:30 to 08:09:59
exit
rule id 1
  action permit
  src-zone "inside"
  dst-zone "outside"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  schedule "shift"
exit
`
	for _, tc := range []struct {
		start   string
		want    migrate.Fidelity
		widened bool
	}{{"08:00:30", migrate.FidelityApproximate, true}, {"08:00:00", migrate.FidelityExact, false}} {
		res, src, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, strings.Replace(stone, "08:00:30", tc.start, 1), migrate.Mapping{})
		it := item(res, migrate.ItemKindRule, "1")
		if got := item(res, migrate.ItemKindSchedule, "shift"); got.Fidelity != tc.want || it.Fidelity != tc.want || len(it.Target) != 1 {
			t.Fatalf("start %s: schedule %+v, rule %+v", tc.start, got, it)
		}
		source, _ := src.Rule("1")
		target, _ := back.Rule(it.Target[0])
		at := time.Date(2026, time.June, 1, 8, 0, 0, 0, time.UTC)
		if !target.ActiveAt(at) || source.ActiveAt(at) == tc.widened || !source.ActiveAt(at.Add(time.Minute)) || !target.ActiveAt(at.Add(time.Minute)) ||
			source.ActiveAt(at.Add(10*time.Minute)) || target.ActiveAt(at.Add(10*time.Minute)) {
			t.Fatalf("start %s: wrong inclusive start or exclusive end after command readback", tc.start)
		}
	}
}

func TestManagementInterfacesDoNotBecomeForwardingPorts(t *testing.T) {
	t.Parallel()
	const stone = `zone "inside"
exit
interface MGT0 local
  zone "inside"
  ip address 192.0.2.1/24
  bind pbr-policy "management-only"
exit
interface ethernet0/1
  zone "inside"
  ip address 198.51.100.1/24
exit
ip vrouter "trust-vr"
  ip route 203.0.113.0/24 MGT0
  snatrule id 1 from address-book "Any" to address-book "Any" service "Any" eif MGT0 trans-to eif-ip mode dynamicport
exit
pbr-policy "management-only" vrouter "trust-vr"
  match id 1
    nexthop 198.51.100.2
  exit
exit
`
	m := migrate.Mapping{Interfaces: map[string]string{"MGT0": "ethernet1/9", "ethernet0/1": "ethernet1/1"}}
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stone, m)
	for _, it := range []migrate.Item{item(res, migrate.ItemKindInterface, "MGT0"), item(res, migrate.ItemKindRoute, "trust-vr 203.0.113.0/24")} {
		if it.Fidelity != migrate.FidelityUntranslatable || len(it.Target) != 0 {
			t.Errorf("out-of-band traffic must stay outside the target forwarding table: %+v", it)
		}
	}
	if _, found := back.Interface("ethernet1/9"); found {
		t.Error("zone membership recreated the management port as a data port")
	}
	if b := item(res, migrate.ItemKindPolicyBinding, "management-only@MGT0"); b.Fidelity != migrate.FidelityUntranslatable || len(back.PolicyRoutes())+len(back.NATRules()) != 0 {
		t.Errorf("management-port PBR and NAT must not create forwarding rules: %+v", b)
	}
	for _, tc := range []struct {
		address string
		exits   int
	}{{"192.0.2.8", 0}, {"203.0.113.8", 0}, {"198.51.100.8", 1}} {
		dst, err := traffic.ParseAddressSet(tc.address)
		if err != nil {
			t.Fatal(err)
		}
		if paths, _ := back.Forward("default", dst); len(paths) != tc.exits {
			t.Errorf("%s: got %d egresses, want %d", tc.address, len(paths), tc.exits)
		}
	}
}

func TestWeeklyScheduleReadback(t *testing.T) {
	t.Parallel()
	const stone = `schedule "shifts"
  periodic daily 08:00:00 to 08:09:59
  periodic weekdays 17:00:00 to 17:09:59
  periodic saturday 23:50:00 to 00:09:59
  periodic sunday 24:00:00 to 01:09:59
exit
rule id 1
  action permit
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  schedule "shifts"
exit
`
	res, src, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stone, migrate.Mapping{})
	schedule, rule := item(res, migrate.ItemKindSchedule, "shifts"), item(res, migrate.ItemKindRule, "1")
	if schedule.Fidelity != migrate.FidelityExact || rule.Fidelity != migrate.FidelityExact || len(rule.Target) != 1 {
		t.Fatalf("daily, weekday and overnight periods share one weekly schedule: %+v, %+v", schedule, rule)
	}
	before, _ := src.Rule("1")
	after, _ := back.Rule(rule.Target[0])
	sunday := time.Date(2026, time.May, 31, 0, 0, 0, 0, time.UTC)
	for minute := range 7 * 24 * 60 {
		at := sunday.Add(time.Duration(minute) * time.Minute)
		if before.ActiveAt(at) != after.ActiveAt(at) {
			t.Fatalf("schedule activity differs at %s", at)
		}
	}
	// Identical weekday and minute fields select different instants when
	// the destination interprets the commands in a different time zone.
	cfg := src.Config()
	cfg.Location = time.FixedZone("UTC+08", 8*60*60)
	cfg.TimeZone = cfg.Location.String()
	target, err := platform(t, firemon.VendorPaloAlto).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	res, err = migrate.Translate(cfg, migrate.Mapping{}, target)
	if err != nil {
		t.Fatal(err)
	}
	if schedule, rule := item(res, migrate.ItemKindSchedule, "shifts"), item(res, migrate.ItemKindRule, "1"); schedule.Fidelity != migrate.FidelityApproximate || rule.Fidelity != migrate.FidelityApproximate {
		t.Fatalf("recurrences require equivalent source and target clocks: %+v, %+v", schedule, rule)
	}
}

func TestPBRKeepsForwardingContext(t *testing.T) {
	t.Parallel()
	const stone = `zone "red"
  vrouter "red-vr"
exit
zone "blue"
  vrouter "blue-vr"
  bind pbr-policy "via-blue"
exit
interface ethernet0/1
  zone "red"
  ip address 192.0.2.1/24
exit
interface ethernet0/2
  zone "blue"
  ip address 192.0.2.2/24
exit
pbr-policy "via-blue" vrouter "blue-vr"
  match id 1
    nexthop 192.0.2.9
  exit
exit
`
	ports := migrate.Mapping{Interfaces: map[string]string{"ethernet0/1": "ethernet1/1", "ethernet0/2": "ethernet1/2"}}
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stone, ports)
	routes := back.PolicyRoutesFor("blue", "")
	if it := item(res, migrate.ItemKindPolicyRoute, "via-blue/1"); it.Fidelity != migrate.FidelityExact || len(routes) != 1 || routes[0].Spec().Interface != "ethernet1/2" {
		t.Fatalf("overlapping subnets in different virtual routers: %+v", it)
	}
	ecmp := strings.Replace(stone, `vrouter "red-vr"`, `vrouter "blue-vr"`, 1)
	res, _, back = translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, ecmp, ports)
	if it := item(res, migrate.ItemKindPolicyRoute, "via-blue/1"); it.Fidelity != migrate.FidelityUntranslatable || len(back.PolicyRoutes()) != 0 {
		t.Fatalf("one explicit target interface cannot represent two source exits: %+v", it)
	}
	const pan = `set zone red network layer3 ethernet1/1
set zone blue network layer3 ethernet1/2
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set rulebase pbf rules forced from zone red
set rulebase pbf rules forced action forward egress-interface ethernet1/1
set rulebase pbf rules forced action forward nexthop ip-address 198.51.100.9
`
	res, _, back = translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, pan, migrate.Mapping{})
	if it := item(res, migrate.ItemKindPolicyRoute, "forced/pbf"); it.Fidelity != migrate.FidelityUntranslatable || len(back.PolicyRoutes()) != 0 {
		t.Fatalf("a next-hop-only target would choose a different exit: %+v", it)
	}
	cfg, err := platform(t, firemon.VendorPaloAlto).Parse(strings.Replace(pan, "198.51.100.9", "192.0.2.9", 1))
	if err != nil {
		t.Fatal(err)
	}
	target, err := platform(t, firemon.VendorHillstone).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	render := target.Render
	target.Render = func(plan *design.Plan) (design.Script, error) {
		s, err := render(plan)
		for i, command := range s.Commands {
			s.Commands[i] = strings.Replace(command, "ip address 192.0.2.1/24", "ip address 203.0.113.1/24", 1)
		}
		return s, err
	}
	res, err = migrate.Translate(cfg, migrate.Mapping{}, target)
	if err != nil {
		t.Fatal(err)
	}
	if it := item(res, migrate.ItemKindPolicyRoute, "forced/pbf"); it.Fidelity != migrate.FidelityApproximate || !strings.Contains(it.Reason, "forwarding") {
		t.Fatalf("the unchanged PBR commands now have an unreachable gateway: %+v", it)
	}
}

func TestPBFMonitorAndSymmetricReturn(t *testing.T) {
	t.Parallel()
	const network = `set zone inside network layer3 ethernet1/1
set zone outside network layer3 ethernet1/2
set network interface ethernet ethernet1/2 layer3 ip 192.0.2.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set rulebase pbf rules outbound from zone inside
set rulebase pbf rules outbound action forward egress-interface ethernet1/2
set rulebase pbf rules outbound action forward nexthop ip-address 192.0.2.9
`
	const rule = "set rulebase pbf rules outbound "
	for _, tc := range []struct {
		name, settings string
		fidelity       migrate.Fidelity
		conditional    bool
	}{
		{"disabled return", rule + "enforce-symmetric-return enabled no\n" + rule + "enforce-symmetric-return nexthop-address-list 192.0.2.5\n", migrate.FidelityExact, false},
		{"enforced return", rule + "enforce-symmetric-return enabled yes\n" + rule + "enforce-symmetric-return nexthop-address-list [ 192.0.2.5 192.0.2.6 ]\n", migrate.FidelityUntranslatable, false},
		{"disable on monitor failure", rule + "action forward monitor disable-if-unreachable yes\n", migrate.FidelityUntranslatable, true},
		{"monitor profile", rule + "action forward monitor profile observed\n" + rule + "action forward monitor disable-if-unreachable no\n", migrate.FidelityUntranslatable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, src, target := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, network+tc.settings, migrate.Mapping{})
			from, _ := traffic.ParseAddressSet("198.51.100.1")
			to, _ := traffic.ParseAddressSet("192.0.2.2")
			got, err := query.New(src, query.Options{}).Query(query.Request{FromZone: "inside", Src: from, Dst: to, Service: traffic.AnyService()})
			if err != nil {
				t.Fatal(err)
			}
			seen := map[bool]bool{}
			for _, p := range got.Paths {
				for _, cond := range p.Conditions {
					if cond.PolicyRoute == "outbound/pbf" {
						seen[cond.Matches] = true
					}
				}
			}
			if tc.conditional {
				if !seen[true] || !seen[false] {
					t.Error("the monitored policy and the ordinary route must both remain possible")
				}
			} else if len(seen) != 0 || len(got.Paths) != 1 || got.Paths[0].PolicyRoute != "outbound/pbf" {
				t.Error("the return-path setting must not change the forward lookup")
			}
			it := item(res, migrate.ItemKindPolicyRoute, "outbound/pbf")
			if it.Fidelity != tc.fidelity || (len(target.PolicyRoutes()) > 0) != (tc.fidelity == migrate.FidelityExact) {
				t.Errorf("unexpected target forwarding entry: %+v", it)
			}
			if !tc.conditional {
				checkSymmetricReturnStorage(t, src, tc.fidelity == migrate.FidelityUntranslatable)
			}
		})
	}
}

func checkSymmetricReturnStorage(t *testing.T, src *firemon.Firewall, enabled bool) {
	t.Helper()
	original := src.PolicyRoutes()[0].Spec()
	if original.SymmetricReturn != enabled || len(original.ReturnNextHops) == 0 {
		t.Fatal("the source must retain both the return mode and configured gateways")
	}
	p := platform(t, firemon.VendorPaloAlto)
	script, err := p.Render(&design.Plan{Changes: []design.Change{design.AddPolicyRoute{Route: original}}})
	if err != nil {
		t.Fatal(err)
	}
	back, err := p.Parse(strings.Join(script.Commands, "\n") + "\n")
	if err != nil || len(back.PolicyRoutes) != 1 || back.PolicyRoutes[0].SymmetricReturn != enabled || !slices.Equal(back.PolicyRoutes[0].ReturnNextHops, original.ReturnNextHops) {
		t.Fatalf("native command readback changed the return path: %v", err)
	}
	raw, err := json.Marshal(src.Config())
	if err != nil {
		t.Fatal(err)
	}
	var stored firemon.Config
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	saved, err := firemon.Compile(&stored)
	if err != nil || saved.Fingerprint() != src.Fingerprint() || !slices.Equal(saved.PolicyRoutes()[0].Spec().ReturnNextHops, original.ReturnNextHops) {
		t.Fatalf("stored return configuration lost its fingerprint or gateways: %v", err)
	}
	changed := src.Config()
	changed.PolicyRoutes[0].ReturnNextHops[0] = original.NextHop
	other, err := firemon.Compile(changed)
	if err != nil || other.Fingerprint() == src.Fingerprint() || original.ReturnNextHops[0] == original.NextHop {
		t.Fatalf("a gateway change must affect only the modified configuration: %v", err)
	}
}

func TestIPv6MigrationBothDirections(t *testing.T) {
	t.Parallel()
	const stone = `zone "inside"
exit
interface ethernet0/1
 zone "inside"
 ip address 192.0.2.1/24
 ipv6 address 2001:db8:1::1/64
exit
ip vrouter "trust-vr"
 ipv6 route 2001:db8:2::/64 2001:db8:1::2
exit`
	const pan = `set zone inside network layer3 ethernet1/1
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/1 layer3 ipv6 address 2001:db8:1::1/64 enable-on-interface yes
set network interface ethernet ethernet1/1 layer3 ipv6 enabled yes
set network virtual-router default interface ethernet1/1
set network virtual-router default routing-table ipv6 static-route second destination 2001:db8:2::/64
set network virtual-router default routing-table ipv6 static-route second nexthop ipv6-address 2001:db8:1::2`
	for _, c := range []struct {
		src, dst          firemon.Vendor
		text, vr, in, out string
		required          []string
		undo              string
	}{
		{firemon.VendorHillstone, firemon.VendorPaloAlto, stone, "trust-vr", "ethernet0/1", "ethernet1/1",
			[]string{" layer3 ip 192.0.2.1/24", " ipv6 enabled yes", " ipv6 address 2001:db8:1::1/64 enable-on-interface yes", " routing-table ipv6 static-route ", " nexthop ipv6-address 2001:db8:1::2"}, " routing-table ipv6 static-route "},
		{firemon.VendorPaloAlto, firemon.VendorHillstone, pan, "default", "ethernet1/1", "ethernet0/1",
			[]string{"ip address 192.0.2.1/24", "ipv6 address 2001:db8:1::1/64", "ipv6 route 2001:db8:2::/64 2001:db8:1::2"}, "no ipv6 route 2001:db8:2::/64"},
	} {
		res, _, back := translate(t, c.src, c.dst, c.text, migrate.Mapping{Interfaces: map[string]string{c.in: c.out}})
		for _, token := range c.required {
			if !strings.Contains(strings.Join(res.Script.Commands, "\n"), token) {
				t.Fatalf("%s native commands missing %q", c.dst, token)
			}
		}
		cfg := back.Config()
		if !strings.Contains(strings.Join(res.Script.Rollback, "\n"), c.undo) ||
			len(cfg.Interfaces) != 1 || len(cfg.Interfaces[0].Addresses) != 2 || len(cfg.Routes) != 1 ||
			cfg.Routes[0].Destination.String() != "2001:db8:2::/64" || cfg.Routes[0].NextHop.String() != "2001:db8:1::2" ||
			item(res, migrate.ItemKindRoute, c.vr+" 2001:db8:2::/64").Fidelity != migrate.FidelityExact {
			t.Fatalf("%s migration did not retain dual-stack forwarding: %+v, %+v", c.dst, cfg.Interfaces, cfg.Routes)
		}
	}
}

// The same hosts and service exist on both tenants. Only red publishes the VIP.
func TestNATVirtualRouterRoundTrip(t *testing.T) {
	t.Parallel()
	const src = `zone "redzone"
 vrouter "red"
exit
zone "bluezone"
 vrouter "blue"
exit
interface ethernet0/1
 zone "redzone"
 ip address 198.51.100.1/24
exit
interface ethernet0/2
 zone "bluezone"
 ip address 198.51.100.1/24
exit
ip vrouter "red"
 dnatrule id 1 to ip 198.51.100.90/32 trans-to ip 198.51.100.91
exit
ip vrouter "blue"
exit`
	forward := migrate.Mapping{Interfaces: map[string]string{"ethernet0/1": "ethernet1/1", "ethernet0/2": "ethernet1/2"}}
	res, original, pan := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, src, forward)
	panRule := item(res, migrate.ItemKindNAT, "1")
	if len(panRule.Target) != 1 || panRule.Fidelity != migrate.FidelityExact || res.NeedsReview() {
		t.Fatalf("scoped DNAT to Palo Alto: %+v, %s", panRule, res.ReadbackIssue)
	}
	commands := strings.Join(res.Script.Commands, "\n")
	reverse := migrate.Mapping{Interfaces: map[string]string{"ethernet1/1": "ethernet0/1", "ethernet1/2": "ethernet0/2"}}
	res, _, stone := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, commands, reverse)
	if got := item(res, migrate.ItemKindNAT, panRule.Target[0]); got.Fidelity != migrate.FidelityExact || res.NeedsReview() {
		t.Fatalf("scoped DNAT to StoneOS: %+v, %s", got, res.ReadbackIssue)
	}
	for _, fw := range []*firemon.Firewall{original, pan, stone} {
		checkTenantDNAT(t, fw, "red", "198.51.100.91")
		checkTenantDNAT(t, fw, "blue", "198.51.100.90")
	}
	// Removing the ingress restriction makes the PAN rule global. One target
	// routing table cannot reproduce its behavior on both overlapping networks.
	global := strings.ReplaceAll(commands, "from redzone", "from any")
	if global == commands {
		global = strings.ReplaceAll(commands, "from [ redzone ]", "from any")
	}
	if global == commands {
		t.Fatal("expected native PAN-OS NAT ingress restriction")
	}
	res, _, stone = translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, global, reverse)
	if !slices.Contains(res.DisabledNATs, panRule.Target[0]) || !res.NeedsReview() || !stone.NATRules()[0].Spec().Disabled {
		t.Fatalf("global NAT must require review: %v", res.DisabledNATs)
	}
}

func checkTenantDNAT(t *testing.T, fw *firemon.Firewall, tenant, want string) {
	t.Helper()
	req := query.Request{VirtualRouter: tenant}
	req.Src, _ = traffic.ParseAddressSet("198.51.100.8")
	req.Dst, _ = traffic.ParseAddressSet("198.51.100.90")
	req.Service, _ = traffic.ParseServiceSet("tcp/443")
	result, err := query.New(fw, query.Options{}).Query(req)
	if err != nil || len(result.Paths) != 1 || result.Paths[0].Translated.Dst.String() != want {
		t.Fatalf("%s router %s: wanted destination %s, got %+v, %v", fw.Vendor(), tenant, want, result, err)
	}
}

func TestTranslateContextCancelsTargetReadback(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source, err := platform(t, firemon.VendorHillstone).ParseContext(ctx, stoneConf)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(source)
	if err != nil {
		t.Fatal(err)
	}
	target, err := platform(t, firemon.VendorPaloAlto).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	read := target.ParseContext
	target.ParseContext = func(ctx context.Context, text string) (*firemon.Config, error) {
		cancel()
		return read(ctx, text)
	}
	res, err := migrate.TranslateContext(ctx, fw, migrate.Mapping{}, target)
	if !errors.Is(err, context.Canceled) || len(res.Script.Commands) != 0 || res.ReadbackFingerprint != "" {
		t.Fatalf("cancelled migration returned commands or a readback: %v", err)
	}
	for _, v := range []firemon.Vendor{firemon.VendorHillstone, firemon.VendorPaloAlto} {
		if cfg, err := platform(t, v).ParseContext(ctx, ""); cfg != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled %s parse: %v", v, err)
		}
	}
}

func TestStaticMigrationPreservesPrimaryAndEqualCostExits(t *testing.T) {
	t.Parallel()
	// The original implicit distance is 10 on PAN-OS and 1 on StoneOS.
	// The explicit alternative at 5 must remain on the same side of it.
	const pan = `set zone east network layer3 ethernet1/1
set zone west network layer3 ethernet1/2
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set network virtual-router default routing-table ip static-route a destination 203.0.113.0/24
set network virtual-router default routing-table ip static-route a interface ethernet1/1
set network virtual-router default routing-table ip static-route b destination 203.0.113.0/24
set network virtual-router default routing-table ip static-route b interface ethernet1/2
set network virtual-router default routing-table ip static-route b admin-dist 5`
	const stone = `zone "east"
exit
zone "west"
exit
interface ethernet0/1
 zone "east"
 ip address 192.0.2.1/24
exit
interface ethernet0/2
 zone "west"
 ip address 198.51.100.1/24
exit
ip vrouter "trust-vr"
 ip route 203.0.113.0/24 "ethernet0/1"
 ip route 203.0.113.0/24 "ethernet0/2" distance 5
exit`
	for _, c := range []struct {
		source, target firemon.Vendor
		native, a, b   string
		zones          []string
	}{
		{firemon.VendorPaloAlto, firemon.VendorHillstone, pan, "ethernet1/", "ethernet0/", []string{"west"}},
		{firemon.VendorHillstone, firemon.VendorPaloAlto, stone, "ethernet0/", "ethernet1/", []string{"east"}},
		{firemon.VendorHillstone, firemon.VendorPaloAlto, strings.ReplaceAll(stone, "distance 5", "distance 1"), "ethernet0/", "ethernet1/", []string{"east", "west"}},
	} {
		m := migrate.Mapping{Interfaces: map[string]string{c.a + "1": c.b + "1", c.a + "2": c.b + "2"}}
		result, src, back := translate(t, c.source, c.target, c.native, m)
		for _, f := range []*firemon.Firewall{src, back} {
			dst, err := traffic.ParseAddressSet("203.0.113.0/24")
			if err != nil {
				t.Fatal(err)
			}
			exits, lost := f.Forward(f.Config().Semantics.DefaultVirtualRouter, dst)
			var zones []string
			for _, e := range exits {
				zones = append(zones, e.Zone)
			}
			slices.Sort(zones)
			if !lost.IsEmpty() || !slices.Equal(zones, c.zones) {
				t.Fatalf("%s exits %v, lost %v; want %v", f.Vendor(), zones, lost, c.zones)
			}
		}
		if result.NeedsReview() || len(back.Config().Routes) != 2 {
			t.Fatalf("migration lost routes: %+v / %s", back.Config().Routes, result.ReadbackIssue)
		}
		for _, it := range result.Items {
			if it.Kind == migrate.ItemKindRoute && it.Fidelity != migrate.FidelityExact {
				t.Fatalf("route: %+v", it)
			}
		}
	}
	// An extra more-specific route leaves all requested native records intact
	// but changes forwarding for only half the reviewed prefix.
	in, err := platform(t, firemon.VendorPaloAlto).Parse(pan)
	if err != nil {
		t.Fatal(err)
	}
	target, err := platform(t, firemon.VendorHillstone).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	render := target.Render
	target.Render = func(plan *design.Plan) (design.Script, error) {
		s, err := render(plan)
		s.Commands = append(s.Commands, `ip vrouter "trust-vr"`, ` ip route 203.0.113.128/25 "ethernet0/1"`, "exit")
		return s, err
	}
	result, err := migrate.Translate(in, migrate.Mapping{Interfaces: map[string]string{"ethernet1/1": "ethernet0/1", "ethernet1/2": "ethernet0/2"}}, target)
	if err != nil {
		t.Fatal(err)
	}
	row := item(result, migrate.ItemKindRoute, "default 203.0.113.0/24")
	if !result.NeedsReview() || row.Fidelity != migrate.FidelityApproximate || !strings.Contains(row.Reason, "forwarding") {
		t.Fatalf("unexpected readback accepted: %+v", row)
	}
}

func TestIPv6PolicySelectorsAcrossVendors(t *testing.T) {
	t.Parallel()
	const stone = `address "six"
  ip ::/0
exit
rule id 9
  action permit
  src-addr "six"
  dst-addr "Any"
  service "Any"
exit
`
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stone, migrate.Mapping{})
	report := item(res, migrate.ItemKindRule, "9")
	if report.Fidelity != migrate.FidelityUntranslatable || len(report.Target) != 1 {
		t.Fatalf("widened IPv6-only permit: %+v", report)
	}
	rule, _ := back.Rule(report.Target[0])
	if !rule.Spec().Disabled {
		t.Fatal("IPv6-only permit would also enable IPv4 on target")
	}

	const pan = `set address span ip-netmask ::c000:200/120
set address-group nested static [ span ]
set rulebase security rules projected source nested
set rulebase security rules projected destination any
set rulebase security rules projected action deny
`
	res, original, back := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone, pan, migrate.Mapping{})
	report = item(res, migrate.ItemKindRule, "projected")
	if report.Fidelity != migrate.FidelityExact || len(report.Target) != 1 {
		t.Fatalf("literal target can express both address families: %+v", report)
	}
	before, _ := original.Rule("projected")
	rule, _ = back.Rule(report.Target[0])
	if !before.Match().Src.Equal(rule.Match().Src) || rule.Spec().Disabled {
		t.Fatalf("projection changed: %s -> %s", before.Match().Src, rule.Match().Src)
	}
}

func TestEmptyScheduleMigration(t *testing.T) {
	t.Parallel()
	const config = `schedule "empty"
  description "placeholder"
exit
schedule "work"
  periodic daily 09:00:00 to 17:59:59
exit
rule id 1
  action permit
  src-zone "Any"
  dst-zone "Any"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  schedule "work"
exit
`
	for _, action := range []string{"", "permit", "deny"} {
		text := config
		if action != "" {
			text += `rule id 2
  action ` + action + `
  src-zone "Any"
  dst-zone "Any"
  src-addr "Any"
  dst-addr "Any"
  service "Any"
  schedule "empty"
exit
`
		}
		res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, text, migrate.Mapping{})
		bad := item(res, migrate.ItemKindSchedule, "empty")
		if bad.Fidelity != migrate.FidelityUntranslatable || len(bad.Target) != 0 || bad.Reason == "" || len(back.Config().Schedules) != 1 {
			t.Fatalf("empty schedule must be accounted for but never emitted: %+v", bad)
		}
		if len(back.Rules()) == 0 || back.Rules()[0].Spec().Disabled || back.Rules()[0].Spec().Schedule == "" {
			t.Fatal("unrelated scheduled rule lost")
		}
		if action == "" {
			continue
		}
		r := item(res, migrate.ItemKindRule, "2")
		if r.Fidelity != migrate.FidelityUntranslatable || !containsReview(res, migrate.ReviewSecurityRule, "2") || !res.NeedsReview() || slices.Contains(res.DisabledDenies, "2") != (action == "deny") {
			t.Fatalf("unreported dependency on empty schedule: %+v", r)
		}
		for _, id := range r.Target {
			if got, ok := back.Rule(id); !ok || !got.Spec().Disabled {
				t.Fatal("dependent rule must remain disabled")
			}
		}
	}
}

func TestMigrationOnlyClaimsRenderedInterfacesAndLogs(t *testing.T) {
	t.Parallel()
	const stone = `interface ethernet0/7
exit
rule id 1
 action deny
 src-addr "Any"
 dst-addr "Any"
 service "Any"
 log policy-deny
exit
`
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, stone, migrate.Mapping{})
	unused := item(res, migrate.ItemKindInterface, "ethernet0/7")
	if unused.Fidelity != migrate.FidelityUntranslatable || len(unused.Target) > 0 {
		t.Fatalf("no command for unused interface: %+v", unused)
	}
	out := item(res, migrate.ItemKindRule, "1")
	if out.Fidelity != migrate.FidelityApproximate || !containsReview(res, migrate.ReviewSecurityRule, "1") || len(out.Target) != 1 {
		t.Fatalf("deny logging must be reviewed: %+v", out)
	}
	r, ok := back.Rule(out.Target[0])
	if !ok || r.Action() != firemon.ActionDeny || !r.Spec().Log.End || r.Spec().Log.Deny || r.Spec().Disabled {
		t.Fatal("deny lost logging or changed action")
	}
	if res.ReadbackIssue != "" {
		t.Fatalf("translation plan does not describe the emitted commands: %s", res.ReadbackIssue)
	}
}
