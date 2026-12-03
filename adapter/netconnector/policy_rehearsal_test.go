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
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/secret"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

// Rehearse a committed change and its rollback on one scripted PAN-OS
// session. Only the independent running readback may change the verdict.
func TestClient_PANOSApplyRollbackReadback(t *testing.T) {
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
	commit := func(lines []string) []connectortest.Step {
		steps := []connectortest.Step{reply("configure\n", "Entering configuration mode"+cfg)}
		for _, s := range lines {
			steps = append(steps, reply(s+"\n", cfg))
		}
		return append(steps, reply("commit\n", "Configuration committed successfully"+cfg), reply("exit\n", op))
	}
	reverse := []string{"delete rulebase security rules rehearsal"}
	open := []connectortest.Step{connectortest.Send(op), reply("set cli pager off\n", op)}
	script := slices.Concat(open, capture(nil), commit(body), capture(body), commit(reverse), capture(nil), []connectortest.Step{connectortest.Hangup("exit\n")})
	cli, err := netconnector.New(firemon.VendorPaloAlto, "192.0.2.1", connectortest.NewDialer(t, script),
		credential.Static{Username: "operator", Password: secret.New("fixture")}, 0, 0, paloalto.New(paloalto.Options{}).Parse)
	if err != nil {
		t.Fatal(err)
	}
	space := traffic.Space{
		Src:     traffic.NewAddressSet(netip.MustParsePrefix("192.0.2.5/32")),
		Dst:     traffic.NewAddressSet(netip.MustParsePrefix("198.51.100.9/32")),
		Service: traffic.NewService(traffic.ProtocolTCP, traffic.AnyPort, traffic.Port(443)),
	}
	opErr, closeErr := cli.Open(t.Context(), func(ctx context.Context, s deploy.Session) error {
		read := func(want query.Verdict) string {
			fw, err := s.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			p := query.New(fw, query.Options{}).Evaluate("trust", "dmz", space, time.Now())
			observed, _, at := s.Readback()
			if p.Verdict != want || observed != fw || at.IsZero() {
				t.Fatalf("readback got %s want %s (evidence %v)", p.Verdict, want, at)
			}
			return fw.Fingerprint()
		}
		before := read(query.VerdictDenied)
		if err := commitPolicy(ctx, s, body); err != nil {
			return err
		}
		if active := read(query.VerdictAllowed); active == before {
			t.Fatal("configuration fingerprint unchanged on apply")
		}
		if err := commitPolicy(ctx, s, reverse); err != nil {
			return err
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

// commitPolicy submits one candidate batch and checks the device's commit confirmation.
func commitPolicy(ctx context.Context, s deploy.Session, lines []string) error {
	candidate, ok := s.(deploy.CandidateSession)
	if !ok {
		return errors.New("candidate batch capability missing")
	}
	if err := candidate.Commit(ctx, lines); err != nil {
		return err
	}
	if _, _, ok := s.CommitState(); !ok {
		return errors.New("candidate commit unconfirmed")
	}
	return nil
}
