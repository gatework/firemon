package hillstone_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

const forwardedWeb = `ip vrouter trust-vr
  dnatrule id 40 from address-book Any to ip 198.51.100.80/32 service HTTP trans-to ip 10.0.5.20 port 8080
exit
`

func TestPlanBlockTranslatedService(t *testing.T) {
	t.Parallel()
	cfg := parseFixture(t, "basic.conf")
	fw := compileConfig(t, cfg)
	in := design.Intent{Src: host(t, "203.0.113.9"), Dst: host(t, "198.51.100.80"), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(80))}
	q := in.Request(natNow())
	q.Strict = true
	res, err := query.New(fw, query.Options{}).Query(q)
	if err != nil || res.Verdict != query.VerdictAllowed || res.Paths[0].Policy.Service.String() != "tcp/8080" {
		t.Fatalf("expected reachable publication: %v %v", res, err)
	}
	for _, existing := range []bool{false, true} {
		if existing {
			cfg.Rules = append(cfg.Rules, firemon.SecurityRuleSpec{ID: "11", Action: firemon.ActionDeny,
				Destination: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("198.51.100.80")))}, Services: []string{"HTTP"}})
			fw = compileConfig(t, cfg)
		}
		plan, err := design.New(fw, design.Options{Now: natNow}).PlanBlock(in)
		if err != nil {
			t.Fatal(err)
		}
		if plan.Verified || len(plan.Changes) > 0 || plan.Status != design.StatusIndeterminate {
			t.Fatalf("untranslated deny credited, existing=%t: status %s, verified %t", existing, plan.Status, plan.Verified)
		}
	}
}

func TestPostNATScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, dst string
		port      uint16
		extra     string
		safe      bool
	}{
		{name: "opening private endpoint also opens public port", dst: "10.0.5.20", port: 8080},
		{name: "opening VIP also opens private endpoint", dst: "198.51.100.80", port: 80},
		{name: "unrelated service", dst: "10.0.5.20", port: 443, safe: true},
		{name: "shadowed alias", dst: "10.0.5.20", port: 8080, safe: true, extra: "ip vrouter trust-vr\n  dnatrule id 41 before 40 from address-book Any to ip 198.51.100.80/32 service HTTP trans-to ip 10.0.5.21 port 8080\nexit\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw := compileText(t, natOrderConf+forwardedWeb+tc.extra)
			in := design.Intent{Src: host(t, "203.0.113.209"), Dst: host(t, tc.dst), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(tc.port))}
			planner := design.New(fw, design.Options{Now: natNow, Capabilities: hillstone.Capabilities()})
			plan, err := planner.Plan(in)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Ready() != tc.safe || !tc.safe && len(plan.Changes) != 0 {
				t.Fatalf("scope: status %s, verified %t, unknown %v", plan.Status, plan.Verified, plan.Unknown)
			}
			if !tc.safe {
				return
			}
			if err := plan.VerifyBefore(fw, natNow()); err != nil {
				t.Fatal(err)
			}
			script, err := hillstone.Renderer{}.Render(plan)
			if err != nil {
				t.Fatal(err)
			}
			got := compileText(t, natOrderConf+forwardedWeb+tc.extra+strings.Join(script.Commands, "\n")+"\n")
			if err := plan.VerifyResult(got, natNow()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBlockAliasedBackend(t *testing.T) {
	t.Parallel()
	const allow = `rule id 8
  action permit
  src-zone "outside"
  dst-zone "inside"
  src-addr "Any"
  dst-ip 10.0.5.20/32
  service "Any"
exit
`
	fw := compileText(t, natOrderConf+forwardedWeb+allow)
	in := design.Intent{Src: host(t, "203.0.113.209"), Dst: host(t, "10.0.5.20"), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(8080))}
	p, err := design.New(fw, design.Options{Now: natNow}).PlanBlock(in)
	if err != nil || p.Verified || len(p.Changes) > 0 {
		t.Fatalf("would also block public endpoint: %+v, %v", p, err)
	}
}

func TestHillstoneGlobalLogProfile(t *testing.T) {
	t.Parallel()
	fw := compileText(t, natOrderConf)
	planner := design.New(fw, design.Options{Now: natNow, Capabilities: hillstone.Capabilities()})
	in := design.Intent{Src: host(t, "203.0.113.209"), Dst: host(t, "10.0.5.20"), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)), LogSetting: "PAN-only"}
	plan, err := planner.Plan(in)
	if err != nil || !plan.Ready() {
		t.Fatalf("plan %+v %v", plan, err)
	}
	script, err := hillstone.Renderer{}.Render(plan)
	if err != nil {
		t.Fatal(err)
	}
	got := compileText(t, natOrderConf+strings.Join(script.Commands, "\n")+"\n")
	if err := plan.VerifyResult(got, natNow().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestPostRoutingSourceTranslationAliases(t *testing.T) {
	t.Parallel()
	in := natIntent(t, "203.0.113.209", "10.0.5.20", "tcp/8080", design.NATIntent{Mode: design.NATModeSource, Address: netip.MustParseAddr("198.51.100.99")})
	p, script := natPlan(t, natOrderConf+forwardedWeb, in)
	if p.NAT.Status != design.NATStatusIndeterminate || !strings.Contains(p.NAT.Reason, "also match") || p.Verified || len(script.Commands) != 0 {
		t.Fatalf("SNAT must exclude public port 80: %+v, %v", p.NAT, p.Unknown)
	}
}

func TestMergedExplicitPublication(t *testing.T) {
	t.Parallel()
	fw := compileText(t, natOrderConf)
	public := natIntent(t, "203.0.113.209", "10.0.5.20", "tcp/8080", design.NATIntent{Mode: design.NATModeDestination, Address: netip.MustParseAddr("198.51.100.80"), Port: 80})
	direct := public
	direct.NAT = nil
	opts := design.Options{Now: natNow, Capabilities: hillstone.Capabilities()}
	first, err := design.New(fw, opts).Plan(direct)
	if err != nil || !first.Ready() {
		t.Fatalf("direct access: %v", err)
	}
	updated, err := first.ApplyTo(fw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := design.New(updated, opts).Plan(public)
	if err != nil || !second.Ready() {
		t.Fatalf("explicit publication: %v", err)
	}
	combined := design.Merge(first, second)
	if err := design.VerifyParts(fw, combined, []design.Intent{direct, public}, natNow()); err != nil {
		t.Fatal(err)
	}
	script, err := hillstone.Renderer{}.Render(combined)
	if err != nil {
		t.Fatal(err)
	}
	got := compileText(t, natOrderConf+strings.Join(script.Commands, "\n")+"\n")
	if err := combined.VerifyResult(got, natNow()); err != nil {
		t.Fatal(err)
	}
}

func TestBlockCreditsEffectiveTranslatedDeny(t *testing.T) {
	t.Parallel()
	const deny = `rule id 17
  action deny
  src-addr "Any"
  dst-ip 10.0.5.20/32
  service "Any"
exit
`
	fw := compileText(t, deny+natOrderConf+forwardedWeb)
	in := design.Intent{Src: host(t, "203.0.113.9"), Dst: host(t, "198.51.100.80"), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(80))}
	block, err := design.New(fw, design.Options{Now: natNow}).PlanBlock(in)
	if err != nil {
		t.Fatal(err)
	}
	if !block.Verified || block.Status != design.StatusNoChange || len(block.BlockedBy) != 1 || block.BlockedBy[0] != "17" {
		t.Fatalf("translated deny: %s, %v, %s", block.Status, block.BlockedBy, block.VerifyError)
	}
	if err := block.VerifyBefore(fw, natNow()); err != nil {
		t.Fatal(err)
	}
}
