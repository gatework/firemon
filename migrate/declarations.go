package migrate

import (
	"strings"

	"github.com/gatework/firemon"
)

// Native ownership, suppressed definitions and device tags cannot be
// reconstructed from the translated effective object lists. Report the
// difference without copying vendor commands or tag values into the report.
func (tr *translator) declarationLosses() {
	tr.tagLosses()
	declarations := tr.src.Declarations
	if declarations == nil {
		return
	}
	omitted := func(ref firemon.ObjectRef, reason string) {
		tr.item(ItemKindExternal, ref.String(), FidelityUntranslatable, reason)
		tr.requireReview(ReviewSourceEvidence, ItemKindExternal, ref.String(), reason)
	}
	for _, ref := range declarations.Unrestorable {
		omitted(ref, "native attributes cannot be reproduced on the target")
	}
	for _, shared := range declarations.Shared {
		reason := "shared ownership is not preserved on the target"
		if shared.Shadowed {
			reason = "shadowed shared definition is absent from the effective target configuration"
		}
		if len(shared.Tags) > 0 {
			reason += "; native tags are not preserved"
		}
		omitted(shared.ObjectRef, reason)
	}
}

const nativeTagsLost = "native tags are not preserved on the target"

func (tr *translator) tagLosses() {
	type object struct {
		kind ItemKind
		name string
	}
	tagged := make(map[object]bool)
	add := func(kind ItemKind, name string, tags []string) {
		if len(tags) > 0 {
			tagged[object{kind, name}] = true
		}
	}
	for _, a := range tr.src.Addresses {
		add(ItemKindAddress, a.Name, a.Tags)
	}
	for _, g := range tr.src.AddressGroups {
		add(ItemKindAddressGroup, g.Name, g.Tags)
	}
	for _, s := range tr.src.Services {
		add(ItemKindService, s.Name, s.Tags)
	}
	for _, g := range tr.src.ServiceGroups {
		add(ItemKindServiceGroup, g.Name, g.Tags)
	}
	for _, s := range tr.src.Schedules {
		add(ItemKindSchedule, s.Name, s.Tags)
	}
	for _, n := range tr.src.NATRules {
		if len(n.Tags) != 0 || n.Group != "" {
			tagged[object{ItemKindNAT, n.ID}] = true
		}
	}
	for i := range tr.items {
		item := &tr.items[i]
		if tagged[object{item.Kind, item.Source}] {
			item.Fidelity = max(item.Fidelity, FidelityApproximate)
			item.Reason = strings.TrimPrefix(item.Reason+"; "+nativeTagsLost, "; ")
			tr.requireReview(ReviewSourceEvidence, item.Kind, item.Source, nativeTagsLost)
		}
	}
}
