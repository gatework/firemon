package netconnector_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

// Observe externally applied changes and a rollback from one PAN-OS session.
// Only the independent running readback changes the verdict.
func TestClient_PANOSRunningPolicyReadback(t *testing.T) {
	t.Parallel()
	const op = "\r\nadmin@fw(active)> "
	const cfg = "\r\n[edit]\r\nadmin@fw(active)# "
	baseline := []string{
		"set deviceconfig system hostname fw",
		"set zone trust network layer3 ethernet1/2",
		"set zone dmz network layer3 ethernet1/3",
		"set network interface ethernet ethernet1/2 layer3 ip 192.0.2.1/24",
		"set network interface ethernet ethernet1/3 layer3 ip 198.51.100.1/24",
	}
	var body []string
	for _, f := range []string{"from trust", "to dmz", "source any", "destination any", "application any", "service any", "action allow"} {
		body = append(body, "set rulebase security rules rehearsal "+f)
	}
	reply := connectortest.Reply
	capture := func(lines []string) []connectortest.Step {
		return []connectortest.Step{
			reply("set cli config-output-format set\n", op), reply("show config diff\n", op),
			reply("configure\n", "Entering configuration mode"+cfg),
			reply("show\n", strings.Join(slices.Concat(baseline, lines), "\r\n")+cfg),
			reply("exit\n", op), reply("show config diff\n", op),
			reply("show system info\n", "sw-version: 10.2.4"+op),
		}
	}
	open := []connectortest.Step{connectortest.Send(op), reply("set cli pager off\n", op)}
	script := slices.Concat(open, capture(nil), capture(body), capture(nil), []connectortest.Step{connectortest.Hangup("exit\n")})
	cli, err := netconnector.New(firemon.VendorPaloAlto, "192.0.2.1", connectortest.NewDialer(t, script),
		credential.Static{Username: "operator", Password: secret.New("fixture")}, 0, 0, paloalto.New(paloalto.Options{}).Parse)
	if err != nil {
		t.Fatal(err)
	}
	space := traffic.Space{
		Src:     traffic.NewAddressSet(netip.MustParsePrefix("192.0.2.5/32")),
		Dst:     traffic.NewAddressSet(netip.MustParsePrefix("198.51.100.9/32")),
		Service: traffic.NewService(traffic.ProtocolTCP, traffic.AnyPort(), traffic.Port(443)),
	}
	opErr, closeErr := cli.Open(t.Context(), func(ctx context.Context, s deploy.Session) error {
		read := func(want query.Verdict) string {
			fw, err := s.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			p := query.New(fw, query.Options{}).EvaluateContext(ctx, "trust", "dmz", space, time.Now())
			observed, _, at := s.Readback()
			if p.Verdict != want || observed != fw || at.IsZero() {
				t.Fatalf("readback got %s want %s (evidence %v)", p.Verdict, want, at)
			}
			return fw.Fingerprint()
		}
		before := read(query.VerdictDenied)
		if active := read(query.VerdictAllowed); active == before {
			t.Fatal("configuration fingerprint unchanged on apply")
		}
		if after := read(query.VerdictDenied); after != before {
			t.Fatal("rollback fingerprint differs from original")
		}
		return nil
	})
	if err := errors.Join(opErr, closeErr); err != nil {
		t.Fatal(err)
	}
}
