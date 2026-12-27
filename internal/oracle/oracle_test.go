package oracle_test

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

var at = time.Date(2026, 11, 18, 10, 30, 0, 0, time.UTC)

// stats counts what a cross-check covered.
type stats struct {
	packets, agreed, skipped int
	mismatches               []string
}

// crossCheck asks the engine and the oracle about boundary packets of
// every rule and records every disagreement.
func crossCheck(fw *firemon.Firewall, maxMismatches int) stats {
	engine := query.New(fw, query.Options{Now: func() time.Time { return at }})
	zones := zoneNames(fw)
	var st stats
	for _, r := range fw.Rules() {
		if r.Ignored() {
			continue
		}
		for _, p := range boundaryPackets(r, zones) {
			st.packets++
			msg, ok, skipped := compare(fw, engine, r, p)
			switch {
			case skipped:
				st.skipped++
			case ok:
				st.agreed++
			case len(st.mismatches) < maxMismatches:
				st.mismatches = append(st.mismatches, msg)
			case maxMismatches > 0 && len(st.mismatches) == maxMismatches:
				st.mismatches = append(st.mismatches, "...")
			}
		}
	}
	return st
}

// compare evaluates one packet both ways. Packets the engine translates
// are compared as the policy sees them; packets it cannot pin to one
// point after translation are skipped.
func compare(fw *firemon.Firewall, engine *query.Engine, r *firemon.SecurityRule, p oracle.Packet) (msg string, ok, skipped bool) {
	res, err := engine.Query(query.Request{
		// The oracle models application rules as possible matches: compare
		// with the strict engine (ADR 0017 inference is tested in query).
		Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: true,
	})
	if err != nil {
		return fmt.Sprintf("rule %s %v: engine error %v", r.ID(), p, err), false, false
	}
	if res.Incomplete || len(res.Paths) == 0 {
		return "", false, true
	}
	var permit, unknown bool
	deny := !res.Unrouted.IsEmpty()
	for i := range res.Paths {
		path := &res.Paths[i]
		msg, ok, skip := comparePath(fw, r, p, path)
		if skip {
			skipped = true
			continue
		}
		if !ok {
			return msg, false, false
		}
		switch path.Decisions[0].Outcome {
		case query.OutcomePermit:
			permit = true
		case query.OutcomeDeny, query.OutcomeDefault:
			deny = true
		case query.OutcomeUnknown, query.OutcomeUnset:
			unknown = true
		}
	}
	if skipped {
		return "", false, true
	}
	expected := query.VerdictDenied
	switch {
	case unknown:
		expected = query.VerdictIndeterminate
	case permit && deny:
		expected = query.VerdictPartial
	case permit:
		expected = query.VerdictAllowed
	}
	if res.Verdict != expected {
		return fmt.Sprintf("packet %v: combined paths give %s, want %s", p, res.Verdict, expected), false, false
	}
	return "", true, false
}

// comparePath also checks alternate physical paths sharing a zone. A
// packet is counted as agreed only when every possible path is comparable.
func comparePath(fw *firemon.Firewall, r *firemon.SecurityRule, p oracle.Packet, path *query.Path) (msg string, ok, skipped bool) {
	if len(path.NATUncertain) > 0 || len(path.Conditions) > 0 {
		return "", false, true
	}
	policy, single := point(path.Policy, p)
	if !single {
		return "", false, true
	}
	// Translation can move the packet to other zones: the policy sees
	// the path's.
	policy.From, policy.To = path.From, path.To
	if len(path.Decisions) != 1 {
		return fmt.Sprintf("rule %s %v: %d decisions for one packet", r.ID(), p, len(path.Decisions)), false, false
	}
	d := path.Decisions[0]
	want := oracle.Decide(fw, policy, at)
	if d.Rule != want.Rule || !slices.Equal(ids(d.Possible), ids(want.Possible)) {
		return fmt.Sprintf("rule %s packet %v: engine %s possible %v, oracle %s possible %v",
			r.ID(), policy, name(d.Rule), ids(d.Possible), name(want.Rule), ids(want.Possible)), false, false
	}
	final := outcome(want)
	if d.FallbackOutcome != final {
		return fmt.Sprintf("packet %v: %s gives %s, want %s", policy, name(d.Rule), d.FallbackOutcome, final), false, false
	}
	if !want.Settled() {
		final = query.OutcomeUnknown
	}
	if d.Outcome != final {
		return fmt.Sprintf("packet %v: engine outcome %s, oracle %s (possible %v)", policy, d.Outcome, final, ids(want.Possible)), false, false
	}
	return "", true, false
}

// outcome is the engine outcome of an oracle decision.
func outcome(v oracle.Verdict) query.Outcome {
	switch a := v.Action(); {
	case a == firemon.ActionPermit:
		return query.OutcomePermit
	case a == firemon.ActionDeny && v.Rule != nil:
		return query.OutcomeDeny
	case a == firemon.ActionDeny:
		return query.OutcomeDefault
	default:
		return query.OutcomeUnknown
	}
}

// point returns the packet as the policy sees it when the engine's policy
// space is one point.
func point(s traffic.Space, p oracle.Packet) (oracle.Packet, bool) {
	src, ok1 := single(s.Src)
	dst, ok2 := single(s.Dst)
	if !ok1 || !ok2 {
		return p, false
	}
	var svc []traffic.ServiceRange
	for r := range s.Service.All() {
		svc = append(svc, r)
	}
	if len(svc) != 1 || svc[0].ProtocolLow != svc[0].ProtocolHigh || svc[0].Dst.Low != svc[0].Dst.High || svc[0].Src.Low != svc[0].Src.High {
		return p, false
	}
	p.Src, p.Dst = src, dst
	p.Protocol, p.SrcPort, p.DstPort = svc[0].ProtocolLow, svc[0].Src.Low, svc[0].Dst.Low
	return p, true
}

func single(s traffic.AddressSet) (netip.Addr, bool) {
	rs := s.Ranges()
	if len(rs) != 1 || rs[0].From() != rs[0].To() {
		return netip.Addr{}, false
	}
	return rs[0].From(), true
}

func host(a netip.Addr) traffic.AddressSet {
	return traffic.NewAddressSet(netip.PrefixFrom(a, a.BitLen()))
}

func ids(rs []*firemon.SecurityRule) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.ID()
	}
	return out
}

func name(r *firemon.SecurityRule) string {
	if r == nil {
		return "default"
	}
	return "rule " + r.ID()
}

// zoneNames returns the configured zones, or a placeholder when there are
// none: every packet needs a zone pair.
func zoneNames(fw *firemon.Firewall) []string {
	var out []string
	for _, z := range fw.Config().Zones {
		out = append(out, z.Name)
	}
	if len(out) == 0 {
		out = []string{"z"}
	}
	return out
}

// boundaryPackets returns packets on and just outside the edges of a
// rule's match: the first and last address of the first and last range of
// each address dimension, their neighbours, and the edges of the first and
// last service range. Each packet varies one dimension from a packet the
// rule matches, in each zone pair the rule names first.
func boundaryPackets(r *firemon.SecurityRule, zones []string) []oracle.Packet {
	m, _ := r.Certain()
	if m.IsEmpty() {
		m = r.Bound()
	}
	if m.IsEmpty() {
		return nil
	}
	from, to := r.Zones()
	pairs := [][2]string{{first(from, zones[0]), first(to, zones[0])}}
	if len(from) > 1 || len(to) > 1 {
		pairs = append(pairs, [2]string{last(from, zones[len(zones)-1]), last(to, zones[len(zones)-1])})
	}
	if r.Scope() == firemon.ZoneScopeIntra {
		pairs = [][2]string{{pairs[0][0], pairs[0][0]}}
	}
	srcs, dsts := edges(m.Src), edges(m.Dst)
	svcs := serviceEdges(m.Service)
	if len(srcs) == 0 || len(dsts) == 0 || len(svcs) == 0 {
		return nil
	}
	base := oracle.Packet{Src: srcs[0], Dst: dsts[0], Protocol: svcs[0].proto, SrcPort: svcs[0].src, DstPort: svcs[0].dst}
	var out []oracle.Packet
	for _, z := range pairs {
		b := base
		b.From, b.To = z[0], z[1]
		out = append(out, b)
		for _, a := range srcs[1:] {
			p := b
			p.Src = a
			out = append(out, p)
		}
		for _, a := range dsts[1:] {
			p := b
			p.Dst = a
			out = append(out, p)
		}
		for _, s := range svcs[1:] {
			p := b
			p.Protocol, p.SrcPort, p.DstPort = s.proto, s.src, s.dst
			out = append(out, p)
		}
	}
	return out
}

func first(zs []string, fallback string) string {
	if len(zs) == 0 {
		return fallback
	}
	return zs[0]
}

func last(zs []string, fallback string) string {
	if len(zs) == 0 {
		return fallback
	}
	return zs[len(zs)-1]
}

// edges returns an inside address first, then the edges of the first and
// last ranges and their outside neighbours of the same family.
func edges(s traffic.AddressSet) []netip.Addr {
	rs := s.Ranges()
	if len(rs) == 0 {
		return nil
	}
	out := []netip.Addr{rs[0].From()}
	add := func(a netip.Addr) {
		if a.IsValid() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, r := range []int{0, len(rs) - 1} {
		add(rs[r].To())
		add(rs[r].From().Prev())
		add(rs[r].To().Next())
	}
	return out
}

type svcPoint struct {
	proto    traffic.Protocol
	src, dst uint16
}

// serviceEdges returns a point inside the service first, then the port
// edges of the first and last ranges and their outside neighbours.
func serviceEdges(s traffic.ServiceSet) []svcPoint {
	var rs []traffic.ServiceRange
	for r := range s.All() {
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		return nil
	}
	proto := func(r traffic.ServiceRange) traffic.Protocol {
		if r.ProtocolLow <= traffic.ProtocolTCP && traffic.ProtocolTCP <= r.ProtocolHigh {
			return traffic.ProtocolTCP
		}
		return r.ProtocolLow
	}
	f := rs[0]
	out := []svcPoint{{proto(f), f.Src.Low, f.Dst.Low}}
	add := func(p svcPoint) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, r := range []traffic.ServiceRange{f, rs[len(rs)-1]} {
		p := proto(r)
		add(svcPoint{p, r.Src.Low, r.Dst.High})
		if r.Dst.Low > 0 {
			add(svcPoint{p, r.Src.Low, r.Dst.Low - 1})
		}
		if r.Dst.High < 65535 {
			add(svcPoint{p, r.Src.Low, r.Dst.High + 1})
		}
	}
	return out
}

func report(t *testing.T, st stats) {
	t.Helper()
	t.Logf("packets=%d agreed=%d skipped=%d mismatches=%d", st.packets, st.agreed, st.skipped, len(st.mismatches))
	for _, m := range st.mismatches {
		t.Error(m)
	}
	if st.agreed == 0 {
		t.Error("no packet was compared")
	}
}

// TestOracle_Fixtures cross-checks the engine on the synthetic fixtures.
func TestOracle_Fixtures(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		filepath.Join("..", "..", "vendors", "hillstone", "testdata", "basic.conf"),
		filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"),
	} {
		t.Run(filepath.Base(filepath.Dir(filepath.Dir(path))), func(t *testing.T) {
			t.Parallel()
			d, ok := loadDevice(t, path)
			if !ok {
				t.Fatal("fixture not recognised")
			}
			report(t, crossCheck(d.fw, 20))
		})
	}
}

// TestOracle_Corpus cross-checks the engine on every configuration of the
// private corpus named by FIREMON_CORPUS; it prints aggregate counts only (TST-3).
func TestOracle_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, c corpusCounts) bool {
		r := crossCheck(d.fw, 0)
		c["packets"] += r.packets
		c["agreed"] += r.agreed
		c["skipped"] += r.skipped
		mismatches := r.packets - r.agreed - r.skipped
		c["mismatches"] += mismatches
		return r.agreed > 0 && mismatches == 0
	})
}

func TestOracle_CompoundSpace(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParseAddr("10.0.0.1")
	v6 := netip.MustParseAddr("fd00::1")
	window := firemon.TimeWindow{Start: at.Add(-time.Hour), End: at.Add(time.Hour)}
	fw, err := firemon.Compile(&firemon.Config{
		Vendor:    firemon.VendorHillstone,
		Semantics: firemon.Semantics{InterzoneAction: firemon.ActionDeny},
		AddressGroups: []firemon.AddressGroup{
			{Name: "clients", Members: []string{"nested"}},
			{Name: "nested", Entries: []firemon.AddressEntry{firemon.HostEntry(v4), firemon.HostEntry(v6)}},
			{Name: "incomplete", Members: []string{"incomplete"}},
		},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "1", Action: firemon.ActionDeny, Window: window, Source: []firemon.AddressRef{firemon.NamedAddress("clients")},
				ServiceEntries: []firemon.ServiceEntry{{Protocol: traffic.ProtocolTCP, Src: traffic.Port(3010), Dst: traffic.Port(443)}}},
			{ID: "2", Action: firemon.ActionDeny, Source: []firemon.AddressRef{firemon.NamedAddress("incomplete")},
				ServiceEntries: []firemon.ServiceEntry{{Protocol: traffic.ProtocolUDP, Src: traffic.AnyPort(), Dst: traffic.Port(53)}}},
			{ID: "3", Action: firemon.ActionPermit, Source: []firemon.AddressRef{firemon.NamedAddress("clients")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srcs := []netip.Addr{v4, v4.Next(), v6, v6.Next()}
	dsts := []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("2001:db8::9")}
	var space traffic.Space
	for _, src := range srcs {
		space.Src = space.Src.Union(host(src))
	}
	for _, dst := range dsts {
		space.Dst = space.Dst.Union(host(dst))
	}
	space.Service = traffic.AnyService()
	engine := query.New(fw, query.Options{})
	for _, when := range []time.Time{at, at.Add(2 * time.Hour)} {
		path := engine.EvaluateApplicationContext(t.Context(), "inside", "outside", space, "", when)
		for _, src := range srcs {
			for _, dst := range dsts {
				if src.Is4() != dst.Is4() {
					continue
				}
				for _, svc := range []struct {
					proto    traffic.Protocol
					src, dst uint16
				}{{traffic.ProtocolTCP, 3010, 443}, {traffic.ProtocolTCP, 3011, 443}, {traffic.ProtocolUDP, 3010, 53}} {
					pkt := oracle.Packet{Src: src, Dst: dst, Protocol: svc.proto, SrcPort: svc.src, DstPort: svc.dst, From: path.From, To: path.To}
					checkPartitionDecision(t, fw, path, pkt, when)
				}
			}
		}
	}
}

func checkPartitionDecision(t *testing.T, fw *firemon.Firewall, path query.Path, pkt oracle.Packet, when time.Time) {
	t.Helper()
	packet := traffic.Space{Src: host(pkt.Src), Dst: host(pkt.Dst), Service: pkt.Service()}
	want := oracle.Decide(fw, pkt, when)
	action := outcome(want)
	if !want.Settled() {
		action = query.OutcomeUnknown
	}
	matches := 0
	for _, d := range path.Decisions {
		if d.Space.ContainsSpace(packet) {
			matches++
			if d.Rule != want.Rule || d.Outcome != action || !slices.Equal(ids(d.Possible), ids(want.Possible)) {
				t.Errorf("packet %+v at %v: got %v/%s want %v/%s", pkt, when, name(d.Rule), d.Outcome, name(want.Rule), action)
			}
		}
	}
	if matches != 1 {
		t.Errorf("got %d regions for packet %+v at %v", matches, pkt, when)
	}
}

func TestOracleApplicationDefaultWithExplicitServices(t *testing.T) {
	t.Parallel()
	entries := func(port uint16) []firemon.ServiceEntry {
		return []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(port))}
	}
	cfg := &firemon.Config{
		Vendor: firemon.VendorPaloAlto, Zones: []firemon.Zone{{Name: "in"}, {Name: "out"}},
		Applications: firemon.ServiceBook{"ssh": entries(22)},
		Services:     []firemon.Service{{Name: "https", Entries: entries(443)}},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "first", Action: firemon.ActionDeny, DefaultPorts: true, Conditions: []firemon.Condition{firemon.ApplicationCondition("ssh")},
				Services: []string{"https"}, ServiceEntries: entries(8443)},
			{ID: "fallback", Action: firemon.ActionPermit},
		},
	}
	for _, unresolved := range []bool{false, true} {
		if unresolved {
			cfg.Rules[0].Services = append(cfg.Rules[0].Services, "missing")
		}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		engine := query.New(fw, query.Options{})
		for _, port := range []uint16{22, 443, 8443, 12345} {
			p := oracle.Packet{Src: netip.MustParseAddr("192.0.2.5"), Dst: netip.MustParseAddr("198.51.100.80"),
				From: "in", To: "out", Protocol: traffic.ProtocolTCP, DstPort: port}
			got := oracle.Decide(fw, p, at)
			wantSettled := !unresolved && port == 12345
			if got.Settled() != wantSettled || got.Action() != firemon.ActionPermit {
				t.Errorf("port %d unresolved=%t: %+v", port, unresolved, got)
			}
			if msg, ok, skipped := compare(fw, engine, fw.Rules()[0], p); !ok || skipped {
				t.Errorf("port %d unresolved=%t skipped=%t: %s", port, unresolved, skipped, msg)
			}
		}
	}
}

// Invalid masks cannot turn a possible deny into a host-only test or a
// possible exclusion into an unconditional permit for the rest of a subnet.
func TestHillstoneMalformedMaskFirstMatch(t *testing.T) {
	t.Parallel()
	const zones = "zone trust\nexit\nzone dmz\nexit\n"
	const rule = "rule id 1\n  action %s\n  src-addr partial\n  dst-addr Any\n  service Any\nexit\n" +
		"rule id 2\n  action %s\n  src-addr Any\n  dst-addr Any\n  service Any\nexit\n"
	p := oracle.Packet{Src: netip.MustParseAddr("192.0.2.5"), Dst: netip.MustParseAddr("198.51.100.7"), Protocol: traffic.ProtocolTCP, SrcPort: 3024, DstPort: 443, From: "trust", To: "dmz"}
	for _, tc := range []struct{ operand, first, second string }{
		{"ip 192.0.2.0 255.255.255.999", "deny", "permit"},
		{"ip 192.0.2.0/24\n  exclude ip 192.0.2.0 255.255.255.999", "permit", "deny"},
	} {
		text := zones + "address partial\n  " + tc.operand + "\nexit\n" + fmt.Sprintf(rule, tc.first, tc.second)
		cfg, err := hillstone.New(hillstone.Options{}).ParseContext(t.Context(), text)
		if err != nil {
			t.Fatal(err)
		}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		v := oracle.Decide(fw, p, at)
		if v.Settled() || len(v.Possible) != 1 || v.Possible[0].ID() != "1" || v.Rule == nil || v.Rule.ID() != "2" {
			t.Fatalf("invalid first-match proof for %q: %+v", tc.operand, v)
		}
		engine := query.New(fw, query.Options{})
		if msg, ok, skipped := compare(fw, engine, v.Possible[0], p); !ok || skipped {
			t.Fatalf("not independently confirmed: skipped=%t, %s", skipped, msg)
		}
		for _, strict := range []bool{true, false} {
			res, err := engine.QueryContext(t.Context(), query.Request{Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: strict})
			if err != nil || res.Verdict != query.VerdictIndeterminate {
				t.Fatalf("strict=%t: %+v, %v", strict, res, err)
			}
		}
	}
}
