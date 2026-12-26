package query_test

import (
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
)

// StoneOS CLI User Guide, Firewall packet processing. A BNAT hit bypasses
// both ordinary NAT tables, including the one on the opposite side.
func TestStaticFirstStopsBothDynamicTables(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("in", "untrust", "dmz", "", ""), permit("out", "dmz", "untrust", "", ""))
	cfg.Semantics.NATOrder = firemon.NATOrderSeparate
	cfg.Semantics.StaticNATFirst = true
	cfg.StaticMappings = []firemon.StaticMappingSpec{{ID: "static", Real: inline("172.16.0.5/32"), Mapped: inline("198.51.100.5/32")}}
	cfg.NATRules = []firemon.NATRuleSpec{
		{ID: "ordinary-dst", Destination: []firemon.AddressRef{inline("192.0.2.2/32")}, TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("10.0.0.2/32")}, Port: 8080}},
		{ID: "ordinary-src", TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("203.0.113.11/32")}}},
	}
	for _, tt := range []struct{ src, dst, outSrc, outDst string }{
		{"192.0.2.2", "198.51.100.5", "192.0.2.2", "172.16.0.5"},
		{"172.16.0.5", "192.0.2.2", "198.51.100.5", "192.0.2.2"},
	} {
		r := req(t, tt.src, tt.dst, "tcp/443")
		got := queryOne(t, cfg, r)
		if got.Verdict != query.VerdictAllowed || len(got.Paths) != 1 {
			t.Errorf("%s -> %s: got %v, want allowed", tt.src, tt.dst, got.Verdict)
			continue
		}
		p := got.Paths[0]
		if !p.Leaving().Equal(req(t, tt.outSrc, tt.outDst, "tcp/443").Space()) || !p.Original.Equal(r.Space()) || !p.Policy.Src.Equal(r.Src) || !p.Policy.Dst.Equal(addrs(t, tt.outDst)) {
			t.Errorf("unexpected rewrites %v -> %v -> %v", p.Original, p.Policy, p.Leaving())
		}
	}
	cfg.StaticMappings[0].Disabled = true
	got := queryOne(t, cfg, req(t, "172.16.0.5", "192.0.2.2", "tcp/443"))
	if len(got.Paths) != 1 || !got.Paths[0].Leaving().Equal(req(t, "203.0.113.11", "10.0.0.2", "tcp/8080").Space()) {
		t.Fatalf("disabled static blocked ordinary NAT: %+v", got)
	}
}
