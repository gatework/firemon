package paloalto_test

import (
	"errors"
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
	"github.com/gatework/firemon/vendors/paloalto"
)

func designFixture(t *testing.T, src, dst, svc, from, to string) (*firemon.Firewall, *design.Plan, design.Script) {
	t.Helper()
	fw, err := firemon.Compile(parseFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{FromZone: from, ToZone: to, Name: "req-42", Description: "ticket 42"}
	in.Src, _ = traffic.ParseAddressSet(src)
	in.Dst, _ = traffic.ParseAddressSet(dst)
	in.Service, _ = traffic.ParseServiceSet(svc)
	p, err := design.New(fw, design.Options{Now: func() time.Time { return time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC) }}).Plan(in)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified || p.Status != design.StatusChange {
		t.Fatalf("plan %s verified=%v", p.Status, p.Verified)
	}
	script, err := paloalto.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return fw, p, script
}

func TestRenderer_Golden(t *testing.T) {
	t.Parallel()
	_, _, script := designFixture(t, "10.0.5.0/24", "172.16.0.40-172.16.0.41", "tcp/8443,tcp/8000-8010", "trust", "dmz")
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

// TestRenderer_RoundTrip appends the rendered commands to the configuration
// and checks that the device would then permit the intent.
func TestRenderer_RoundTrip(t *testing.T) {
	t.Parallel()
	_, p, script := designFixture(t, "10.0.5.0/24", "172.16.0.40-172.16.0.41", "tcp/8443", "trust", "dmz")
	raw, err := os.ReadFile(filepath.Join("testdata", "basic.conf"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw) + strings.Join(script.Commands, "\n") + "\n"
	cfg, err := paloalto.New(paloalto.Options{}).Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := query.New(fw, query.Options{}).Query(query.Request{Src: p.Intent.Src, Dst: p.Intent.Dst, Service: p.Intent.Service, FromZone: "trust", ToZone: "dmz"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != query.VerdictAllowed {
		t.Fatalf("after rendering: %s", res.Verdict)
	}
}

func TestRenderer_Groups(t *testing.T) {
	t.Parallel()
	p := &design.Plan{Changes: []design.Change{
		design.AddAddressGroup{Group: firemon.AddressGroup{Name: "g", Members: []string{"a", "b c"}}},
		design.AddServiceGroup{Group: firemon.ServiceGroup{Name: "s", Members: []string{"x"}}},
	}}
	s, err := paloalto.Renderer{}.Render(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`set address-group g static [ a "b c" ]`, "set service-group s members [ x ]"}
	if strings.Join(s.Commands, "\n") != strings.Join(want, "\n") || s.Rollback[0] != "delete service-group s" {
		t.Fatalf("got %q / %q", s.Commands, s.Rollback)
	}
}

func TestRenderer_DenyResponse(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	const base = "set rulebase security rules block action "
	for _, action := range []string{"deny", "drop", "reset-client", "reset-server", "reset-both"} {
		cfg, fw := compileSet(t, base+action+"\n")
		r, ok := fw.Rule("block")
		if !ok || r.Action() != firemon.ActionDeny || !r.Decidable() {
			t.Fatalf("unexpected policy decision for %s", action)
		}
		if prev := seen[fw.Fingerprint()]; prev != "" {
			t.Errorf("%s and %s share a fingerprint", action, prev)
		}
		seen[fw.Fingerprint()] = action
		p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: cfg.Rules[0]}}}
		s, err := paloalto.Renderer{}.Render(p)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(s.Rollback, "\n") + "\n"
		_, restored := compileSet(t, text)
		if !strings.Contains(text, base+action+"\n") || restored.Fingerprint() != fw.Fingerprint() {
			t.Errorf("rollback lost %s: %v", action, s.Rollback)
		}
	}
}

func TestParse_DefaultDenyResponse(t *testing.T) {
	t.Parallel()
	for _, zone := range []string{"interzone", "intrazone"} {
		prefix := "set rulebase default-security-rules rules " + zone + "-default action "
		_, deny := compileSet(t, prefix+"deny\n")
		_, drop := compileSet(t, prefix+"drop\n")
		if deny.Fingerprint() == drop.Fingerprint() {
			t.Errorf("%s default denial response missing from fingerprint", zone)
		}
		_, unknown := compileSet(t, prefix+"unsupported\n")
		if len(unknown.EvaluationGaps()) == 0 {
			t.Errorf("%s default action could not be evaluated", zone)
		}
	}
}

func TestRenderer_UnknownAction(t *testing.T) {
	t.Parallel()
	cfg, fw := compileSet(t, "set rulebase security rules block action unsupported\n")
	r, ok := fw.Rule("block")
	if !ok || r.Ignored() || r.Decidable() {
		t.Fatal("unknown actions must remain possible matches")
	}
	p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: cfg.Rules[0]}}}
	if s, err := (paloalto.Renderer{}).Render(p); err == nil || len(s.Commands) != 0 {
		t.Fatal("unrestorable rule was deleted")
	}
}

func TestRenderer_CleanupDenyResponses(t *testing.T) {
	t.Parallel()
	const first = "set rulebase security rules first source 192.0.2.1\nset rulebase security rules first action reset-client\n"
	const last = "set rulebase security rules last source 192.0.2.2\nset rulebase security rules last action "
	for _, response := range []string{"reset-client", "reset-server"} {
		_, fw := compileSet(t, first+last+response+"\n")
		rep := converge.Analyze(fw, converge.Options{})
		if response != "reset-client" {
			if rep.Count(converge.CategoryMergeable) != 0 {
				t.Error("rules with different denial responses proposed for merge")
			}
			// The independent plan proof must also reject a supplied merge.
			rep.Findings = []converge.Finding{{Category: converge.CategoryMergeable, Tier: converge.TierSafe,
				Rules: []string{"first", "last"}, Merge: &converge.Merge{Keep: "first", Remove: []string{"last"}, Field: design.FieldSource}}}
		}
		plan, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{})
		if response != "reset-client" {
			if !errors.Is(err, converge.ErrNotSafe) || plan != nil {
				t.Errorf("incompatible denial responses passed eligibility: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		s, err := paloalto.Renderer{}.Render(plan)
		if err != nil || !plan.Verified || !strings.Contains(strings.Join(s.Rollback, "\n"), "last action reset-client\n") {
			t.Errorf("matching responses must merge and roll back faithfully: %v, %v", s.Rollback, err)
		}
	}
}

func TestRenderer_RejectsUnrestorableAttributes(t *testing.T) {
	t.Parallel()
	for _, r := range []firemon.SecurityRuleSpec{
		{ID: "foreign", Action: firemon.ActionDeny, DenyResponse: "reject"},
		{ID: "contradiction", Action: firemon.ActionPermit, DenyResponse: "drop"},
		{ID: "unexpected", Action: firemon.ActionDeny, DenyResponse: "drop\nextra"},
		{ID: "invalid", Action: firemon.ActionPermit, Conditions: []firemon.Condition{
			firemon.Criterion(firemon.ConditionUser, "source-user any", "any"),
		}},
	} {
		p := &design.Plan{Changes: []design.Change{design.DeleteRule{Rule: r}}}
		if s, err := (paloalto.Renderer{}).Render(p); err == nil || len(s.Commands)+len(s.Rollback) != 0 {
			t.Errorf("accepted unrestorable rule %s", r.ID)
		}
	}
}
