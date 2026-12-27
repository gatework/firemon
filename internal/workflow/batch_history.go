package workflow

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
	ticket Ticket
	change access.PlannedRule
}

type objectKey struct{ cluster, kind, name string }

type batchHistory struct {
	objects   map[objectKey]Ticket
	tickets   map[int]Ticket
	ancestors map[int][]int
	rules     map[batchRule][]priorRule
	nat       map[batchNAT]Ticket
}

func newBatchHistory() batchHistory {
	return batchHistory{objects: make(map[objectKey]Ticket), tickets: make(map[int]Ticket), ancestors: make(map[int][]int), rules: make(map[batchRule][]priorRule), nat: make(map[batchNAT]Ticket)}
}

// dependencies identifies simulated changes a Ticket reads or extends.
// A hit on the original part of an extended rule remains independent.
func (h batchHistory) dependencies(a access.Assessment) ([]string, []int) {
	needed := map[int]Ticket{}
	for _, crossing := range a.Trace.Crossings {
		h.permitOrigins(crossing, needed)
	}
	for _, fw := range a.Firewalls {
		if fw.Plan.Ready() {
			h.objectOrigins(fw.Cluster, fw.Plan.Changes, needed)
		}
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
	// Each recorded ancestor list is already transitively closed.
	for _, line := range slices.Collect(maps.Keys(needed)) {
		for _, prev := range h.ancestors[line] {
			needed[prev] = h.tickets[prev]
		}
	}
	var labels []string
	lines := slices.Sorted(maps.Keys(needed))
	for _, line := range lines {
		labels = append(labels, cmp.Or(needed[line].ID, fmt.Sprintf("第 %d 行", line)))
	}
	return labels, lines
}

func (h batchHistory) permitOrigins(c inventory.Crossing, needed map[int]Ticket) {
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

func (h batchHistory) record(rep access.Assessment, t Ticket, deps []int) {
	h.tickets[t.Line] = t
	h.ancestors[t.Line] = deps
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
			case design.AddAddress:
				h.objects[objectKey{fw.Cluster, addressObject, n.Address.Name}] = t
			case design.AddService:
				h.objects[objectKey{fw.Cluster, serviceObject, n.Service.Name}] = t
			case design.AddSchedule:
				h.objects[objectKey{fw.Cluster, scheduleObject, n.Schedule.Name}] = t
			case design.AddAddressGroup:
				h.objects[objectKey{fw.Cluster, addressObject, n.Group.Name}] = t
			case design.AddServiceGroup:
				h.objects[objectKey{fw.Cluster, serviceObject, n.Group.Name}] = t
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

const (
	addressObject  = "address"
	serviceObject  = "service"
	scheduleObject = "schedule"
)

// objectOrigins follows references in the rendered changes, including groups
// created this row which themselves use an earlier row's objects.
func (h batchHistory) objectOrigins(cluster string, changes []design.Change, needed map[int]Ticket) {
	use := func(kind string, names ...string) {
		for _, name := range names {
			if t, ok := h.objects[objectKey{cluster, kind, name}]; name != "" && ok {
				needed[t.Line] = t
			}
		}
	}
	addresses := func(refs []firemon.AddressRef) {
		for _, ref := range refs {
			use(addressObject, ref.Name)
		}
	}
	for _, c := range changes {
		switch x := c.(type) {
		case design.AddRule:
			addresses(x.Rule.Source)
			addresses(x.Rule.Destination)
			use(serviceObject, x.Rule.Services...)
			use(scheduleObject, x.Rule.Schedule)
			for _, prev := range h.rules[batchRule{cluster, x.Before}] {
				needed[prev.ticket.Line] = prev.ticket
			}
		case design.ExtendRule:
			if x.Field == design.FieldService {
				use(serviceObject, x.Names...)
			} else {
				use(addressObject, x.Names...)
			}
		case design.AddAddressGroup:
			use(addressObject, x.Group.Members...)
		case design.AddServiceGroup:
			use(serviceObject, x.Group.Members...)
		case design.AddNAT:
			addresses(x.Rule.Source)
			addresses(x.Rule.Destination)
			use(serviceObject, x.Rule.Services...)
			for _, tr := range []firemon.Translation{x.Rule.TranslatedSource, x.Rule.TranslatedDestination} {
				addresses(tr.Addresses)
				use(addressObject, tr.InterfaceAddressObject)
			}
		case design.AddStaticNAT:
			use(addressObject, x.Mapping.Real.Name, x.Mapping.Mapped.Name)
		}
	}
}
