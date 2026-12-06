package cli

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

type batchRule struct{ cluster, id string }

type batchNAT struct {
	batchRule
	vr     string
	side   firemon.NATKind
	static bool
}

type priorRule struct {
	ticket ticket
	change access.PlannedRule
}

type batchHistory struct {
	rules map[batchRule][]priorRule
	nat   map[batchNAT]ticket
}

// dependencies identifies simulated changes a ticket reads or extends.
// A hit on the original part of an extended rule remains independent.
func (h batchHistory) dependencies(a answer) ([]string, []int) {
	needed := map[int]ticket{}
	for _, crossing := range a.trace.Crossings {
		h.permitOrigins(crossing, needed)
	}
	for _, fw := range a.rep.Firewalls {
		for _, change := range fw.Planned {
			for _, prev := range h.rules[batchRule{fw.Cluster, change.Rule.RuleID}] {
				needed[prev.ticket.Line] = prev.ticket
			}
		}
		for _, path := range fw.Paths {
			for _, n := range path.NAT {
				if prev, ok := h.nat[batchNAT{batchRule{fw.Cluster, n.RuleID}, n.VirtualRouter, n.Side, n.Static}]; ok {
					needed[prev.Line] = prev
				}
			}
		}
	}
	var labels []string
	lines := slices.Sorted(maps.Keys(needed))
	for _, line := range lines {
		labels = append(labels, cmp.Or(needed[line].ID, fmt.Sprintf(ticketLineLabel, line)))
	}
	return labels, lines
}

func (h batchHistory) permitOrigins(c inventory.Crossing, needed map[int]ticket) {
	for _, path := range c.Paths {
		for _, d := range path.Decisions {
			if d.Outcome != query.OutcomePermit || d.Rule == nil {
				continue
			}
			for _, prev := range h.rules[batchRule{c.Cluster, d.Rule.ID()}] {
				if prev.change.Kind == "add" || prev.change.OpensTraffic(d.Space) {
					needed[prev.ticket.Line] = prev.ticket
				}
			}
		}
	}
}

func (h batchHistory) record(rep access.Assessment, t ticket) {
	for _, fw := range rep.Firewalls {
		if !fw.Plan.Ready() {
			continue
		}
		for _, pr := range fw.Planned {
			key := batchRule{fw.Cluster, pr.Rule.RuleID}
			h.rules[key] = append(h.rules[key], priorRule{t, pr})
		}
		for _, c := range fw.Plan.Changes {
			switch n := c.(type) {
			case design.AddStaticNAT:
				key := batchRule{fw.Cluster, n.Mapping.ID}
				h.nat[batchNAT{key, n.Mapping.VirtualRouter, firemon.NATKindSource, true}] = t
				h.nat[batchNAT{key, n.Mapping.VirtualRouter, firemon.NATKindDestination, true}] = t
			case design.AddNAT:
				key := batchRule{fw.Cluster, n.Rule.ID}
				if n.Rule.TranslatedSource.Mode != firemon.TranslationModeUnset {
					h.nat[batchNAT{key, n.Rule.VirtualRouter, firemon.NATKindSource, false}] = t
				}
				if n.Bidirectional {
					h.nat[batchNAT{key, "", firemon.NATKindDestination, true}] = t
				}
				if n.Rule.TranslatedDestination.Mode != firemon.TranslationModeUnset {
					h.nat[batchNAT{key, n.Rule.VirtualRouter, firemon.NATKindDestination, false}] = t
				}
			}
		}
	}
}
