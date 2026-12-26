package hillstone_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

var natNow = func() time.Time { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }

func natIntent(t *testing.T, src, dst, svc string, nat design.NATIntent) design.Intent {
	t.Helper()
	in := design.Intent{Name: "req7", NAT: &nat}
	var err1, err2, err3 error
	in.Src, err1 = traffic.ParseAddressSet(src)
	in.Dst, err2 = traffic.ParseAddressSet(dst)
	in.Service, err3 = traffic.ParseServiceSet(svc)
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal(err1, err2, err3)
	}
	return in
}

func natPlan(t *testing.T, conf string, in design.Intent) (*design.Plan, design.Script) {
	t.Helper()
	fw := compileText(t, conf)
	p, err := design.New(fw, design.Options{Now: natNow}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	if p.NAT == nil {
		t.Fatal("no NAT outcome")
	}
	script, err := hillstone.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, script
}

// readBack parses the configuration with the rendered commands appended,
// as the device would list it, and queries req.
func readBack(t *testing.T, conf string, script design.Script, req query.Request) *query.Result {
	t.Helper()
	fw := compileText(t, conf+strings.Join(script.Commands, "\n")+"\n")
	res, err := query.New(fw, query.Options{Now: natNow}).Query(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestNATDesign_SourceAlreadyTranslatedByCatchAll(t *testing.T) {
	t.Parallel()
	p, _ := natPlan(t, natOrderConf, natIntent(t, "10.0.7.0/24", "192.0.2.10", "tcp/443", design.NATIntent{Mode: design.NATModeSource}))
	if p.NAT.Status != design.NATStatusSatisfied || len(p.NAT.Existing) != 1 || p.NAT.Existing[0] != "1" {
		t.Fatalf("snatrule 1 (Any) already translates: %+v", p.NAT)
	}
}

func TestNATDesign_SourcePlacedBeforeTheRuleThatMatchesFirst(t *testing.T) {
	t.Parallel()
	in := natIntent(t, "10.0.7.0/24", "192.0.2.10", "tcp/443", design.NATIntent{Mode: design.NATModeSource, Address: netip.MustParseAddr("198.51.100.77")})
	const otherTable = `ip vrouter "blue"
  snatrule id 1 trans-to ip 198.51.100.22
  snatrule id 99 trans-to ip 198.51.100.23
exit
`
	conf := otherTable + natOrderConf
	p, script := natPlan(t, conf, in)
	if p.NAT.Status != design.NATStatusAdded || p.NAT.Rule != "10" || p.NAT.Before != "1" || !p.Verified {
		t.Fatalf("outcome %+v verified %v %s", p.NAT, p.Verified, p.VerifyError)
	}
	want := `  snatrule id 10 before 1 from address-book "Net_10.0.7.0_24" to address-book "Host_192.0.2.10" service "HTTPS" eif ethernet0/2 trans-to ip 198.51.100.77/32 mode dynamicport`
	if !strings.Contains(strings.Join(script.Commands, "\n"), want) {
		t.Fatalf("commands:\n%s", strings.Join(script.Commands, "\n"))
	}
	if !strings.Contains(strings.Join(script.Rollback, "\n"), `ip vrouter "trust-vr"`+"\n  no snatrule id 10\nexit") {
		t.Fatalf("rollback %v", script.Rollback)
	}
	fw := compileText(t, conf)
	if err := p.VerifyBefore(fw, natNow()); err != nil {
		t.Fatal(err)
	}
	after, err := p.ApplyTo(fw)
	if err != nil {
		t.Fatal(err)
	}
	readback := compileText(t, natOrderConf+strings.Join(script.Commands, "\n")+"\n"+otherTable)
	if after.Fingerprint() != readback.Fingerprint() {
		t.Fatal("simulated configuration differs from native readback in VR order")
	}
	for _, change := range p.Changes {
		if add, ok := change.(design.AddNAT); ok {
			cfg := fw.Config()
			add.Before = "99"
			if err := design.Apply(cfg, []design.Change{add}); err == nil {
				t.Fatal("replayed a foreign anchor")
			}
			add.Before, add.Rule.ID = "", "1"
			if err := design.Apply(cfg, []design.Change{add}); err == nil {
				t.Fatal("reused an occupied ID in the target table")
			}
		}
	}
	res := readBack(t, conf, script, query.Request{Src: in.Src, Dst: in.Dst, Service: in.Service})
	for _, path := range res.Paths {
		if len(path.SourceNAT) != 1 || path.SourceNAT[0].Rule.Spec().ID != "10" || path.SourceNAT[0].Translated.String() != "198.51.100.77" {
			t.Fatalf("after the change the new rule must match first: %+v", path.SourceNAT)
		}
	}
	// Other sources still meet the catch-all.
	rest := readBack(t, conf, script, query.Request{Src: host(t, "10.0.9.9"), Dst: in.Dst, Service: in.Service})
	if got := rest.Paths[0].SourceNAT; len(got) != 1 || got[0].Rule.Spec().ID != "1" {
		t.Fatalf("outside the intent snatrule 1 still applies: %+v", got)
	}
}

func TestNATDesign_DestinationWithPortAndAccess(t *testing.T) {
	t.Parallel()
	in := natIntent(t, "203.0.113.208", "10.0.5.20", "tcp/443", design.NATIntent{
		Mode: design.NATModeDestination, Address: netip.MustParseAddr("198.51.100.50"), Port: 8443,
	})
	p, script := natPlan(t, natOrderConf, in)
	if p.NAT.Status != design.NATStatusAdded || p.NAT.Rule != "1" || !p.Verified || p.Status != design.StatusChange {
		t.Fatalf("plan %s verified %v %s nat %+v unknown %v", p.Status, p.Verified, p.VerifyError, p.NAT, p.Unknown)
	}
	text := strings.Join(script.Commands, "\n")
	if !strings.Contains(text, `dnatrule id 1 from address-book "Host_203.0.113.208" to ip 198.51.100.50/32 service "TCP_8443" trans-to ip 10.0.5.20/32 port 443`) {
		t.Fatalf("commands:\n%s", text)
	}
	pub, _ := traffic.ParseServiceSet("tcp/8443")
	res := readBack(t, natOrderConf, script, query.Request{Src: in.Src, Dst: host(t, "198.51.100.50"), Service: pub})
	if res.Verdict != query.VerdictAllowed || len(res.Paths) != 1 || res.Paths[0].DestinationNAT == nil {
		t.Fatalf("published service must be translated and permitted: %s %+v", res.Verdict, res.Paths)
	}
	outside := readBack(t, natOrderConf, script, query.Request{Src: host(t, "203.0.113.209"), Dst: host(t, "198.51.100.50"), Service: pub})
	for _, path := range outside.Paths {
		if path.DestinationNAT != nil {
			t.Fatal("an unrequested client reached the new publication")
		}
	}
	// This StoneOS destination rule has no ingress-zone operand. The client
	// matches on another physical interface too.
	bound := in
	bound.FromZone = "outside"
	proposal, commands := natPlan(t, natOrderConf, bound)
	if proposal.Verified || len(commands.Commands) != 0 || proposal.NAT.Status != design.NATStatusIndeterminate {
		t.Fatal("an outside-only ticket produced an all-ingress mapping")
	}
	for _, typ := range []string{"until", "schedule"} {
		timed := in
		if typ == "until" {
			timed.Until = natNow().Add(time.Hour)
		} else {
			timed.Schedule = "workday"
		}
		proposal, commands := natPlan(t, natOrderConf, timed)
		if proposal.Verified || proposal.NAT.Status != design.NATStatusIndeterminate || len(commands.Commands) > 0 {
			t.Fatalf("%s produced permanent NAT", typ)
		}
	}
}

func TestNATDesign_DestinationNeedsAnAddress(t *testing.T) {
	t.Parallel()
	p, _ := natPlan(t, natOrderConf, natIntent(t, "203.0.113.208", "10.0.5.20", "tcp/443", design.NATIntent{Mode: design.NATModeDestination}))
	if p.NAT.Status != design.NATStatusNeedsAddress || p.Status != design.StatusIndeterminate || len(p.Changes) != 0 {
		t.Fatalf("plan %+v", p.NAT)
	}
}

func TestNATDesign_ChoosePublication(t *testing.T) {
	t.Parallel()
	wide := "dnatrule id 61 from address-book Any to ip 198.51.100.60/32 service HTTP trans-to ip 10.0.5.20 port 8080"
	scoped := "dnatrule id 62 from ip 203.0.113.9/32 to ip 198.51.100.61/32 service HTTP trans-to ip 10.0.5.20 port 8080"
	for _, order := range []string{wide + "\n" + scoped, scoped + "\n" + wide} {
		conf := natOrderConf + "ip vrouter \"trust-vr\"\n" + order + "\nexit\n"
		for _, tc := range []struct {
			name, src, assigned, want string
			port                      uint16
			status                    design.NATStatus
		}{
			{"both serve client", "203.0.113.9", "", "", 80, design.NATStatusNeedsAddress},
			{"one serves client", "203.0.113.10", "", "198.51.100.60", 80, design.NATStatusSatisfied},
			{"new port", "203.0.113.9", "", "", 9000, design.NATStatusNeedsAddress},
			{"assigned port also opens two existing VIPs", "203.0.113.9", "198.51.100.61", "198.51.100.61", 9000, design.NATStatusIndeterminate},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				nat := design.NATIntent{Mode: design.NATModeDestination, Port: tc.port}
				if tc.assigned != "" {
					nat.Address = netip.MustParseAddr(tc.assigned)
				}
				in := natIntent(t, tc.src, "10.0.5.20", "tcp/8080", nat)
				p, script := natPlan(t, conf, in)
				if p.NAT.Status != tc.status || p.NAT.Address != tc.want {
					t.Fatalf("NAT result %+v", p.NAT)
				}
				if tc.status == design.NATStatusIndeterminate && (p.Verified || len(script.Commands) != 0 || len(p.Changes) != 0) {
					t.Fatalf("unverified publication: %+v, commands %v", p.NAT, script.Commands)
				}
				if tc.status == design.NATStatusNeedsAddress && (p.Verified || p.Ready() || len(script.Commands) != 0 ||
					!strings.Contains(p.NAT.Reason, "198.51.100.60 198.51.100.61")) {
					t.Fatalf("ambiguous plan %+v, commands %v", p.NAT, script.Commands)
				}
			})
		}
	}
}

func TestNATDesign_EgressAddressSelection(t *testing.T) {
	t.Parallel()
	first := "snatrule id 10 from ip 10.0.5.1/32 to address-book Any service Any eif ethernet0/3 trans-to ip 203.0.113.7 mode dynamicport"
	second := "snatrule id 11 from ip 10.0.5.2/32 to address-book Any service Any eif ethernet0/3 trans-to ip 203.0.113.8 mode dynamicport"
	for _, tc := range []struct {
		name, rules, src, address, iface string
		status                           design.NATStatus
	}{
		{"interface PAT", "", "10.0.7.9", "", "ethernet0/3", design.NATStatusAdded},
		{"single pool", first, "10.0.7.9", "203.0.113.7", "", design.NATStatusAdded},
		{"two pools", first + "\n" + second, "10.0.7.9", "", "", design.NATStatusNeedsAddress},
		{"reordered pools", second + "\n" + first, "10.0.7.9", "", "", design.NATStatusNeedsAddress},
		{"already served", first + "\n" + second, "10.0.5.2", "", "", design.NATStatusSatisfied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conf := strings.Replace(natOrderConf, `bind pbr-policy "inside-pbr"`, "", 1) + "ip vrouter \"trust-vr\"\n" + tc.rules + "\nexit\n"
			in := natIntent(t, tc.src, "198.18.0.10", "tcp/443", design.NATIntent{Mode: design.NATModeSource})
			p, script := natPlan(t, conf, in)
			if p.NAT.Status != tc.status || p.NAT.Address != tc.address || p.NAT.Interface != tc.iface {
				t.Fatalf("NAT result %+v", p.NAT)
			}
			if tc.status == design.NATStatusNeedsAddress && (p.Ready() || len(script.Commands) != 0 ||
				!strings.Contains(p.NAT.Reason, "203.0.113.7") || !strings.Contains(p.NAT.Reason, "203.0.113.8")) {
				t.Fatalf("ambiguous egress %+v, commands %v", p.NAT, script.Commands)
			}
		})
	}
}

func TestNATDesign_RejectCrossFamilyTranslation(t *testing.T) {
	t.Parallel()
	for _, mode := range []design.NATMode{design.NATModeSource, design.NATModeDestination, design.NATModeStatic} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			in := natIntent(t, "10.0.7.8", "192.0.2.10", "tcp/443", design.NATIntent{Mode: mode, Address: netip.MustParseAddr("2001:db8::6")})
			p, script := natPlan(t, natOrderConf, in)
			if p.NAT.Status != design.NATStatusIndeterminate || p.Verified || p.Ready() || len(script.Commands) != 0 || !strings.Contains(p.NAT.Reason, "cross-family") {
				t.Fatalf("NAT result %+v, commands %v", p.NAT, script.Commands)
			}
		})
	}
}

func TestNATDesign_Static(t *testing.T) {
	t.Parallel()
	in := natIntent(t, "203.0.113.208", "10.0.5.21", "tcp/22", design.NATIntent{Mode: design.NATModeStatic, Address: netip.MustParseAddr("198.51.100.51")})
	// The existing inside permit would send other clients to the server
	// through its new public address, on services outside the ticket.
	unsafe, commands := natPlan(t, natOrderConf, in)
	if unsafe.Verified || unsafe.NAT.Status != design.NATStatusIndeterminate || len(commands.Commands) != 0 {
		t.Fatal("the mapping would publish the server outside the ticket")
	}
	safe := "ip vrouter blue\n  bnatrule id 99 virtual ip 198.51.100.99 real ip 10.254.0.99\nexit\n" +
		strings.Replace(natOrderConf, "action permit", "action deny", 1)
	p, script := natPlan(t, safe, in)
	if p.NAT.Status != design.NATStatusAdded || !p.Verified {
		t.Fatalf("plan %s %s %+v", p.Status, p.VerifyError, p.NAT)
	}
	if !strings.Contains(strings.Join(script.Commands, "\n"), "bnatrule id 1 virtual ip 198.51.100.51/32 real ip 10.0.5.21/32") {
		t.Fatalf("commands %v", script.Commands)
	}
	fw := compileText(t, safe)
	if err := p.VerifyBefore(fw, natNow()); err != nil {
		t.Fatal(err)
	}
	changed := fw.Config()
	if err := design.Apply(changed, p.Changes); err != nil {
		t.Fatal(err)
	}
	other := in
	other.Name, other.NAT, other.Src = "direct-access", nil, host(t, "203.0.113.209")
	// This second request names the real IP only. A post-NAT security rule
	// could also expose the same port through the first ticket's public IP.
	next, err := design.New(compileConfig(t, changed), design.Options{Now: natNow}).Plan(other)
	if err != nil || next.Ready() || next.Verified || len(next.Changes) != 0 {
		t.Fatalf("direct access would expose the existing public mapping: %v", err)
	}
	combined := design.Merge(p, next)
	if err := design.VerifyParts(fw, combined, []design.Intent{in, other}, natNow()); err == nil || combined.Ready() {
		t.Fatal("combined plan exceeded the reviewed public mapping")
	}
	peer := query.Request{Src: host(t, "10.0.1.2"), Dst: host(t, "198.51.100.51"), Service: in.Service, Strict: true}
	if outside := readBack(t, safe, script, peer); outside.Verdict != query.VerdictDenied {
		t.Fatal("the reviewed mapping opened another client")
	}
	for _, path := range readBack(t, natOrderConf, script, peer).Paths {
		if path.Verdict == query.VerdictAllowed && path.DestinationNAT != nil && path.DestinationNAT.Translated.Equal(in.Dst) {
			return // The same mapping on the original baseline actually exposes the server.
		}
	}
	t.Fatal("expected the broad inside permit to expose the mapped server")
}

func host(t *testing.T, a string) traffic.AddressSet {
	t.Helper()
	s, err := traffic.ParseAddressSet(a)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestNATDesign_ReadbackMatchesPrediction checks what deployment checks:
// the device's configuration after the commands equals the baseline with
// the plan applied.
func TestNATDesign_ReadbackMatchesPrediction(t *testing.T) {
	t.Parallel()
	intents := []design.Intent{
		natIntent(t, "10.0.7.0/24", "192.0.2.10", "tcp/443", design.NATIntent{Mode: design.NATModeSource, Address: netip.MustParseAddr("198.51.100.77")}),
		natIntent(t, "10.0.8.0/24", "192.0.2.10", "tcp/443", design.NATIntent{Mode: design.NATModeSource, Interface: "ethernet0/2", Address: netip.Addr{}}),
		natIntent(t, "203.0.113.208", "10.0.5.20", "tcp/443", design.NATIntent{Mode: design.NATModeDestination, Address: netip.MustParseAddr("198.51.100.50"), Port: 8443}),
		natIntent(t, "203.0.113.208", "10.0.5.21", "tcp/22", design.NATIntent{Mode: design.NATModeStatic, Address: netip.MustParseAddr("198.51.100.51")}),
	}
	for _, in := range intents {
		p, script := natPlan(t, natOrderConf, in)
		if len(p.Changes) == 0 {
			continue
		}
		predicted := mustParse(t, hillstone.Options{}, natOrderConf)
		if err := design.Apply(predicted, p.Changes); err != nil {
			t.Fatal(err)
		}
		want := compileConfig(t, predicted)
		got := compileText(t, natOrderConf+strings.Join(script.Commands, "\n")+"\n")
		if want.Fingerprint() != got.Fingerprint() {
			t.Errorf("%s: readback differs from the prediction", in.NAT.Mode)
		}
	}
}
