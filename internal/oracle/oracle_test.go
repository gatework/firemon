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
	coverage                 corpusCounts
}

// crossCheck asks the engine and the oracle about boundary packets of
// every rule and records every disagreement.
func crossCheck(fw *firemon.Firewall, maxMismatches int) stats {
	engine := query.New(fw, query.Options{Now: func() time.Time { return at }})
	zones := zoneNames(fw)
	st := stats{coverage: make(corpusCounts)}
	for _, r := range fw.Rules() {
		if r.Ignored() {
			st.coverage["rules_ignored"]++
			continue
		}
		packets := boundaryPackets(r, zones)
		if len(packets) == 0 {
			st.coverage["rules_empty"]++
			continue
		}
		st.coverage["rules_sampled"]++
		reached := false
		for _, p := range packets {
			st.packets++
			check := compare(fw, engine, r, p)
			switch {
			case check.skip != "":
				st.skipped++
				st.coverage[check.skip]++
			case check.failure == "":
				st.agreed++
				reached = reached || check.reached
				if check.conflict {
					st.coverage["conflicts"]++
				}
				if p.Src.Is4() {
					st.coverage["agreed_ipv4"]++
				} else {
					st.coverage["agreed_ipv6"]++
				}
				switch {
				case p.Protocol.IsICMP():
					st.coverage["agreed_icmp"]++
				case !p.Protocol.HasPorts():
					st.coverage["agreed_portless"]++
				}
			case len(st.mismatches) < maxMismatches:
				st.mismatches = append(st.mismatches, check.failure)
			case maxMismatches > 0 && len(st.mismatches) == maxMismatches:
				st.mismatches = append(st.mismatches, "...")
			}
		}
		if reached {
			st.coverage["rules_reached"]++
		}
	}
	return st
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
		for key, n := range r.coverage {
			c[key] += n
		}
		c["packets"] += r.packets
		c["agreed"] += r.agreed
		c["skipped"] += r.skipped
		mismatches := r.packets - r.agreed - r.skipped
		c["mismatches"] += mismatches
		switch {
		case r.coverage["rules_sampled"]+r.coverage["rules_empty"] == 0:
			c["oracle_not_applicable"]++
			return true
		case r.agreed == 0:
			c["oracle_uncovered"]++
			return false
		case r.coverage["rules_reached"] == 0:
			c["oracle_no_rule_reached"]++
		}
		return mismatches == 0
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
			if got := compare(fw, engine, fw.Rules()[0], p); got.failure != "" || got.skip != "" {
				t.Errorf("port %d unresolved=%t: %+v", port, unresolved, got)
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
		if got := compare(fw, engine, v.Possible[0], p); got.failure != "" || got.skip != "" {
			t.Fatalf("not independently confirmed: %+v", got)
		}
		for _, strict := range []bool{true, false} {
			res, err := engine.QueryContext(t.Context(), query.Request{Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: strict})
			if err != nil || res.Verdict != query.VerdictIndeterminate {
				t.Fatalf("strict=%t: %+v, %v", strict, res, err)
			}
		}
	}
}
