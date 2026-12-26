package cli

import (
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
)

func TestBatchNATDependenciesUsePhysicalTable(t *testing.T) {
	t.Parallel()
	h := batchHistory{nat: map[batchNAT]ticket{}}
	dnat := func(vr string) design.AddNAT {
		return design.AddNAT{Rule: firemon.NATRuleSpec{ID: "1", VirtualRouter: vr, TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress}}}
	}
	record := func(line int, c design.Change) {
		p := &design.Plan{Kind: design.PlanKindAccess, Status: design.StatusChange, Verified: true, Changes: []design.Change{c}}
		h.record(access.Assessment{Firewalls: []access.ClusterAssessment{{Cluster: "edge", Plan: p}}}, ticket{Line: line})
	}
	record(5, dnat("blue"))
	record(6, dnat("red"))
	record(7, design.AddNAT{Rule: firemon.NATRuleSpec{ID: "web", TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress}}, Bidirectional: true})
	for _, tc := range []struct {
		id, vr string
		static bool
		want   []int
	}{
		{"1", "blue", false, []int{5}}, {"1", "red", false, []int{6}}, {"1", "green", false, nil}, {"web", "", true, []int{7}},
	} {
		n := access.NAT{RuleID: tc.id, VirtualRouter: tc.vr, Static: tc.static, Side: firemon.NATKindDestination}
		a := answer{rep: searchReport{Assessment: access.Assessment{Firewalls: []access.ClusterAssessment{{Cluster: "edge", Paths: []access.Path{{NAT: []access.NAT{n}}}}}}}}
		_, got := h.dependencies(a)
		if !slices.Equal(got, tc.want) {
			t.Errorf("rule %s in %q dependencies %v, want %v", tc.id, tc.vr, got, tc.want)
		}
	}
}
