package hillstone_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

func designFixture(t *testing.T, src, dst, svc string) (*design.Plan, design.Script) {
	t.Helper()
	fw, err := firemon.Compile(parseFixture(t, "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{Name: "req-42", Description: "ticket 42"}
	in.Src, _ = traffic.ParseAddressSet(src)
	in.Dst, _ = traffic.ParseAddressSet(dst)
	in.Service, _ = traffic.ParseServiceSet(svc)
	p, err := design.New(fw, design.Options{Now: func() time.Time { return time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC) }}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified || p.Status != design.StatusChange {
		t.Fatalf("plan %s verified=%v unknown=%v", p.Status, p.Verified, p.Unknown)
	}
	script, err := hillstone.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, script
}

func TestRenderer_Golden(t *testing.T) {
	t.Parallel()
	_, script := designFixture(t, "10.0.5.0/24", "172.16.0.40-172.16.0.41", "tcp/8443,udp/53")
	got := "# commands\n" + strings.Join(script.Commands, "\n") + "\n# rollback\n" + strings.Join(script.Rollback, "\n") + "\n"
	golden := filepath.Join("testdata", "render.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Fatalf("golden mismatch (-want +got), rerun with -update:\n%s", diff)
	}
}

// TestRenderer_RoundTrip appends the rendered blocks to the configuration
// and checks that the device would then permit the intent.
func TestRenderer_RoundTrip(t *testing.T) {
	t.Parallel()
	p, script := designFixture(t, "10.0.5.0/24", "172.16.0.40-172.16.0.41", "tcp/8443")
	raw, err := os.ReadFile(filepath.Join("testdata", "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw) + strings.Join(script.Commands, "\n") + "\n"
	cfg, err := hillstone.New(hillstone.Options{}).Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := query.New(fw, query.Options{}).Query(query.Request{Src: p.Intent.Src, Dst: p.Intent.Dst, Service: p.Intent.Service})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != query.VerdictAllowed {
		t.Fatalf("after rendering: %s", res.Verdict)
	}
}

func TestRenderer_IPv6Range(t *testing.T) {
	t.Parallel()
	p := &design.Plan{Changes: []design.Change{design.AddAddress{Address: firemon.Address{Name: "v6r", Entries: []firemon.AddressEntry{
		firemon.RangeEntry(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::9")),
	}}}}}
	s, err := hillstone.Renderer{}.Render(p)
	if err != nil || s.Commands[0] != `address "v6r" ipv6` {
		t.Fatalf("got %v %v", s.Commands, err)
	}
}

func TestRenderer_DenyResponse(t *testing.T) {
	t.Parallel()
	const rule = "rule id 1\n  src-addr Any\n  dst-addr Any\n  service Any\n  action "
	deny := compileText(t, rule+"deny\nexit\n")
	reject := compileText(t, rule+"reject\nexit\n")
	r, ok := reject.Rule("1")
	if !ok || !r.Decidable() || r.Action() != firemon.ActionDeny {
		t.Fatal("reject must still deny")
	}
	if deny.Fingerprint() == reject.Fingerprint() {
		t.Error("reject and deny share a fingerprint")
	}
	p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: r.Spec()}}}
	s, err := hillstone.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(s.Rollback, "\n") + "\n"
	if !strings.Contains(text, "  action reject\n") || compileText(t, text).Fingerprint() != reject.Fingerprint() {
		t.Errorf("rollback lost reject: %v", s.Rollback)
	}
	updated := compileText(t, text+"rule id 1\n  action deny\nexit\n")
	if updated.Fingerprint() != deny.Fingerprint() {
		t.Error("action replacement retained the prior response")
	}
}

func TestRenderer_UnsupportedHandling(t *testing.T) {
	t.Parallel()
	const rule = "rule id 1\n  src-addr Any\n  dst-addr Any\n  service Any\n  action "
	seen := map[string]bool{}
	for _, line := range []string{"permit\n  session-limit 1", "permit\n  session-limit 2", "permit\n  assistant ftp", "permit\n  qos-tag voice", "unknown", "another"} {
		fw := compileText(t, rule+line+"\nexit\n")
		r, ok := fw.Rule("1")
		if !ok || r.Ignored() || r.Decidable() != strings.HasPrefix(line, "permit") {
			t.Errorf("unexpected match for %q", line)
		}
		if seen[fw.Fingerprint()] {
			t.Errorf("lost handling in fingerprint for %q", line)
		}
		seen[fw.Fingerprint()] = true
		p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: r.Spec()}}}
		if s, err := (hillstone.Renderer{}).Render(p); err == nil || len(s.Commands) != 0 {
			t.Errorf("unrestorable rule %q was deleted", line)
		}
	}
}

func TestRenderer_CleanupHandling(t *testing.T) {
	t.Parallel()
	const body = "  action permit\n  dst-addr Any\n  service Any\n  session-limit 1\n"
	fw := compileText(t, "rule id 1\n  src-ip 192.0.2.1/32\n"+body+"exit\n"+
		"rule id 2\n  src-ip 192.0.2.2/32\n"+body+"exit\n"+
		"rule id 3\n  src-addr Any\n  disable\n"+body+"exit\n")
	rep := converge.Analyze(fw, converge.Options{})
	if f, ok := rep.Find("disabled:3"); !ok || f.Tier != converge.TierReview {
		t.Errorf("unrestorable rule proposed for deletion: %+v", f)
	}
	if rep.Count(converge.CategoryMergeable) != 0 {
		t.Error("merging identical per-rule limits can change the total limit")
	}
	rep.Findings = []converge.Finding{{Category: converge.CategoryDisabled, Tier: converge.TierSafe, Rules: []string{"3"}}}
	if plan, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{}); err == nil && plan.Verified {
		t.Error("caller-supplied deletion of unrestorable rule was verified")
	}
}
