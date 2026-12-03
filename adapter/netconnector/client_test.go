package netconnector_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/secret"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/vendors/paloalto"
)

// Scripted device sessions keep their transcripts inside this test run.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "firemon-scripted-recordings-*")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("EXPECT_RECORD_DIR", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := os.RemoveAll(dir); err != nil {
		panic(err)
	}
	os.Exit(code)
}

func TestNew(t *testing.T) {
	t.Parallel()
	parse := func(string) (*firemon.Config, error) { return &firemon.Config{}, nil }
	creds := credential.Static{Username: "admin", Password: secret.New("x")}
	tr := connectortest.NewDialer(t)
	if _, err := netconnector.New(firemon.VendorUnset, "192.0.2.1", tr, creds, 0, 0, parse); !errors.Is(err, netconnector.ErrUnsupportedVendor) {
		t.Fatalf("unset vendor: %v", err)
	}
	if _, err := netconnector.New(firemon.VendorHillstone, "fw1", tr, creds, 0, 0, parse); err == nil {
		t.Fatal("a name is not a device address")
	}
	for v, platform := range map[firemon.Vendor]string{firemon.VendorHillstone: "hillstone", firemon.VendorPaloAlto: "palo_alto"} {
		c, err := netconnector.New(v, "192.0.2.1", tr, creds, 0, 0, parse)
		if err != nil {
			t.Fatal(err)
		}
		if d := c.Device(); d.Mgmt.String() != "192.0.2.1" || d.Platform != platform {
			t.Errorf("device %+v", d)
		}
	}
}

func TestTargetManagementAddress(t *testing.T) {
	t.Parallel()
	ids := make(map[string]bool)
	for _, host := range []string{"192.0.2.1", "2001:db8::1", "::1", "fe80::1%en0", "fe80::1%en1"} {
		dev, err := netconnector.Target(firemon.VendorHillstone, host)
		if err != nil || dev.Validate() != nil || dev.Mgmt.String() != host || ids[dev.ID] {
			t.Errorf("management target %s: id %q, validation %v, error %v", host, dev.ID, dev.Validate(), err)
		}
		ids[dev.ID] = true
	}
	mapped, err := netconnector.Target(firemon.VendorHillstone, "::ffff:192.0.2.1")
	if err != nil || mapped.ID != "192.0.2.1" {
		t.Errorf("mapped IPv4 target: %s, %v", mapped.ID, err)
	}
}

func TestWithVersion(t *testing.T) {
	t.Parallel()
	info := "hostname: pa1\nip-address: 192.0.2.1\nsw-version: 10.2.4\nmodel: PA-3220\n"
	if got := netconnector.WithVersion("set deviceconfig system hostname pa1\n", info); got != "sw-version: 10.2.4\nset deviceconfig system hostname pa1\n" {
		t.Fatalf("got %q", got)
	}
	if got := netconnector.WithVersion("set x\n", "error: unknown command\n"); got != "set x\n" {
		t.Fatalf("no version: got %q", got)
	}
}

// A collected PAN-OS baseline, its precheck and its readback come through
// separate public paths but observe the same software version and fingerprint.
func TestClient_PANOSFingerprintAcrossSessions(t *testing.T) {
	t.Parallel()
	begin := []connectortest.Step{
		connectortest.Send("admin@fw> "),
		connectortest.Reply("set cli pager off\n", "set cli pager off\r\n\r\nadmin@fw> "),
	}
	capture := []connectortest.Step{
		connectortest.Reply("set cli config-output-format set\n", "set cli config-output-format set\r\n\r\nadmin@fw> "),
		connectortest.Reply("show config diff\n", "show config diff\r\n\r\nadmin@fw> "),
		connectortest.Reply("configure\n", "configure\r\nEntering configuration mode\r\n[edit]\r\nadmin@fw# "),
		connectortest.Reply("show\n", "show\r\nset deviceconfig system hostname fw\r\n[edit]\r\nadmin@fw# "),
		connectortest.Reply("exit\n", "exit\r\nExiting configuration mode\r\nadmin@fw> "),
		connectortest.Reply("show config diff\n", "show config diff\r\n\r\nadmin@fw> "),
		connectortest.Reply("show system info\n", "show system info\r\nsw-version: 10.2.4\r\nadmin@fw> "),
	}
	read := slices.Concat(begin, capture)
	standby := slices.Clone(capture)
	standby[len(standby)-1] = connectortest.Reply("show system info\n", "show system info\r\nsw-version: 10.2.4\r\nadmin@fw(passive)> ")
	revised := slices.Clone(capture)
	revised[3] = connectortest.Reply("show\n", "show\r\nset deviceconfig system hostname fw\r\nset rulebase security rules web action deny\r\n[edit]\r\nadmin@fw# ")
	counters := []connectortest.Step{connectortest.Reply(paloalto.HitCountCommand+"\n", paloalto.HitCountCommand+"\r\nweb 9 - - - - -\r\nadmin@fw> ")}
	scoped := slices.Clone(capture)
	scoped[3] = connectortest.Reply("show\n", "show\r\nset vsys vsys2 rulebase security rules web action deny\r\n[edit]\r\nadmin@fw# ")
	scopeCommand, err := paloalto.SecurityHitCommand("vsys2", "")
	if err != nil {
		t.Fatal(err)
	}
	scopedCounters := []connectortest.Step{connectortest.Reply(scopeCommand+"\n", scopeCommand+"\r\nVSYS: vsys2\r\nweb 3 - - - - -\r\nadmin@fw> ")}
	logout := []connectortest.Step{connectortest.Hangup("exit\n")}
	tr := connectortest.NewDialer(t, slices.Concat(read, logout), slices.Concat(read, standby, logout),
		slices.Concat(read, counters, capture, logout), slices.Concat(read, counters, revised, logout),
		slices.Concat(begin, scoped, scopedCounters, scoped, logout))
	parser := paloalto.New(paloalto.Options{})
	type contextKey struct{}
	ctx := context.WithValue(t.Context(), contextKey{}, t.Name())
	parseCalls := 0
	parseLive := func(ctx context.Context, raw string) (*firemon.Config, error) {
		if ctx.Value(contextKey{}) != t.Name() {
			t.Fatal("configuration parser lost its operation context")
		}
		parseCalls++
		return parser.ParseContext(ctx, raw)
	}
	c, err := netconnector.NewWithParser(firemon.VendorPaloAlto, "192.0.2.1", tr, credential.Static{Username: "admin", Password: secret.New("fixture")}, 0, 0, parseLive)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.RunningConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parser.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil || cfg.Version != "10.2.4" {
		t.Fatalf("collected version %q, %v", cfg.Version, err)
	}
	op, closeErr := c.Open(ctx, func(ctx context.Context, s deploy.Session) error {
		var prior *firemon.Firewall
		for range 2 {
			started := time.Now()
			cur, err := s.Read(ctx)
			if err != nil {
				return err
			}
			if cur.Fingerprint() != fw.Fingerprint() {
				t.Fatalf("snapshot %s, device %s", fw.Fingerprint(), cur.Fingerprint())
			}
			observed, bytes, at := s.Readback()
			if observed != cur || (prior != nil && prior != cur) || bytes != raw || at.Before(started) || at.After(time.Now()) {
				t.Fatal("unchanged device bytes must reuse their firewall and carry their latest observation time")
			}
			prior = cur
		}
		role, err := s.Role(ctx)
		if failure.Primary(err) != failure.CodeUnsupported || role == firemon.HARoleActive {
			t.Fatalf("latest passive prompt did not veto writing: role %s, error %v", role, err)
		}
		return nil
	})
	if err := errors.Join(op, closeErr); err != nil {
		t.Fatal(err)
	}
	if parseCalls != 1 {
		t.Fatalf("identical deployment reads parsed %d times", parseCalls)
	}
	hitCommand := func(scope string) (string, error) { return paloalto.SecurityHitCommand(scope, "") }
	parseHits := func(scope, raw string) (hits.Snapshot, error) {
		return paloalto.ParseScopedHits(scope, raw, "member", time.Now(), time.UTC)
	}
	stable, err := c.ReadHits(ctx, hitCommand, parseHits)
	if err != nil || stable.Fingerprint != fw.Fingerprint() || stable.Host != c.Device().Mgmt.String() ||
		stable.Vendor != fw.Vendor() || stable.Judge("web", time.Hour) != hits.VerdictUsed {
		t.Fatalf("live counter association: %+v, %v", stable, err)
	}
	drifted, err := c.ReadHits(ctx, hitCommand, parseHits)
	if !errors.Is(err, netconnector.ErrHitsDrift) || len(drifted.Counters) != 0 || drifted.Fingerprint != "" {
		t.Fatalf("counter captured across configuration drift: %+v, %v", drifted, err)
	}
	other, err := c.ReadHits(ctx, hitCommand, parseHits)
	if err != nil || other.Fingerprint == fw.Fingerprint() || other.Judge("web", time.Hour) != hits.VerdictUsed {
		t.Fatalf("scoped counter collection: %+v, %v", other, err)
	}
	if parseCalls != 5 {
		t.Fatalf("stable, changed and scoped counter reads took %d parser calls including deployment, want 5", parseCalls)
	}
}

func TestClient_PANOSCommitEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, result string
		want         failure.Code
	}{
		{"confirmed", "Configuration committed successfully", failure.CodeUnset},
		{"validation rejected", "Validation Error: Invalid object", failure.CodeRejected},
		{"failed", "Commit failed", failure.CodeRejected},
		{"job accepted", "Commit job enqueued with jobid 7", failure.CodeUnconfirmed},
		{"unconfirmed", "", failure.CodeUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const op = "\r\nadmin@fw(active)> "
			const config = "\r\n[edit]\r\nadmin@fw(active)# "
			const line = "set deviceconfig system hostname fw"
			steps := []connectortest.Step{
				connectortest.Send(op), connectortest.Reply("set cli pager off\n", op),
				connectortest.Reply("configure\n", "Entering configuration mode"+config),
				connectortest.Reply(line+"\n", config), connectortest.Reply("commit\n", tc.result+config),
				connectortest.Reply("exit\n", op), connectortest.Hangup("exit\n"),
			}
			c, err := netconnector.New(firemon.VendorPaloAlto, "192.0.2.1", connectortest.NewDialer(t, steps),
				credential.Static{Username: "operator", Password: secret.New("fixture")}, 0, 0, paloalto.New(paloalto.Options{}).Parse)
			if err != nil {
				t.Fatal(err)
			}
			opErr, closeErr := c.Open(t.Context(), func(ctx context.Context, s deploy.Session) error {
				if err := s.Write(ctx, change.Command{Text: line}); err == nil {
					t.Fatal("candidate line acknowledged without a device commit")
				}
				err := s.(deploy.CandidateSession).Commit(ctx, []string{line})
				if candidate, attempted, confirmed := s.CommitState(); !candidate || !attempted || confirmed != (err == nil) {
					t.Fatal("commit evidence disagrees with driver")
				}
				return err
			})
			if closeErr != nil || failure.Primary(opErr) != tc.want {
				t.Fatalf("driver result %v, close %v", opErr, closeErr)
			}
		})
	}
}
