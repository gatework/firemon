package design_test

import (
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// A plan placed before a deny isolating a network carries a high risk;
// one opening a sensitive service across zones a medium one.
func TestPlan_Risks(t *testing.T) {
	t.Parallel()
	isolate := rule("9", firemon.ActionDeny, "trust", "dmz", []firemon.AddressRef{inline("10.0.0.0/16")}, nil)
	cfg := lab(isolate)
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/3389")
	in.Override = true
	p := plan(t, cfg, in)
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified {
		t.Fatalf("plan %s %s", p.Status, p.VerifyError)
	}
	risks := p.Risks(fw)
	after, review, err := p.Preview(fw)
	if err != nil || after.Fingerprint() != p.ExpectedFingerprint() || !slices.Equal(review, risks) {
		t.Fatalf("preview differs from the reviewed configuration or risks: %v", err)
	}
	codes := map[design.RiskCode]design.RiskLevel{}
	for _, r := range risks {
		codes[r.Code] = r.Level
	}
	if codes[design.RiskBypassIsolation] != design.RiskHigh || codes[design.RiskSensitiveService] != design.RiskMedium {
		t.Fatalf("risks %+v", risks)
	}
	if risks[0].Level != design.RiskHigh {
		t.Fatalf("most severe first: %+v", risks)
	}
}

func TestReviewRiskPolicy(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(lab())
	if err != nil {
		t.Fatal(err)
	}
	policy := design.DefaultRiskPolicy()
	policy.SensitiveServices[0].Name = "changed"
	if design.DefaultRiskPolicy().SensitiveServices[0].Name == "changed" {
		t.Fatal("risk settings escaped a single review")
	}
	for _, tc := range []struct {
		prefix string
		policy design.RiskPolicy
		want   design.RiskCode
	}{
		{"::/0", design.RiskPolicy{}, design.RiskAnyAddress},
		{"2001:db8::/47", design.RiskPolicy{}, design.RiskWideNetwork},
		{"2001:db8::/48", design.RiskPolicy{}, ""},
		{"2001:db8::/48", design.RiskPolicy{IPv6Prefix: 64}, design.RiskWideNetwork},
		{"10.0.0.0/15", design.RiskPolicy{}, design.RiskWideNetwork},
		{"10.0.0.0/16", design.RiskPolicy{}, ""},
		{"10.0.0.0/16", design.RiskPolicy{IPv4Prefix: 24}, design.RiskWideNetwork},
	} {
		r := rule("1", firemon.ActionPermit, "trust", "dmz", []firemon.AddressRef{inline(tc.prefix)}, []firemon.AddressRef{inline("2001:db8::1/128")}, "HTTPS")
		p := &design.Plan{Changes: []design.Change{design.AddRule{Rule: r}}}
		_, got, err := p.PreviewWithPolicy(fw, tc.policy)
		if err != nil || tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].Code != tc.want) {
			t.Errorf("%s: risks %v, error %v", tc.prefix, got, err)
		}
	}
	if _, _, err := (&design.Plan{}).PreviewWithPolicy(fw, design.RiskPolicy{IPv6Prefix: 129}); err == nil {
		t.Fatal("out of range prefix accepted")
	}
}
