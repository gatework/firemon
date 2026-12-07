package inventory

import (
	"cmp"
	"fmt"
	"slices"
)

// Applied returns the inventory as it will be once the verified plans are
// deployed to the evaluated member. Standby observations retain their own
// configuration until another collection establishes HA synchronization. Requests answered one after another (a
// batch of tickets) are each designed on the changes before them, so
// objects are reused and rule IDs do not collide.
func (inv *Inventory) Applied(plans []ClusterPlan) (*Inventory, error) {
	members := slices.Clone(inv.given)
	for _, cp := range plans {
		if cp.Plan == nil || !cp.Plan.Verified || len(cp.Plan.Changes) == 0 {
			continue
		}
		name := cmp.Or(cp.Firewall, inv.Primary(cp.Cluster))
		i := slices.IndexFunc(members, func(m Member) bool { return m.Name == name && cmp.Or(m.Cluster, m.Name) == cp.Cluster })
		if i < 0 || name != inv.Primary(cp.Cluster) {
			return nil, fmt.Errorf("inventory: %q is not the evaluated member of %q", name, cp.Cluster)
		}
		fw, err := cp.Plan.ApplyTo(members[i].Firewall)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", name, err)
		}
		members[i].Firewall = fw
		members[i].Evidence = Evidence{Source: "planned", Fingerprint: fw.Fingerprint(), HA: members[i].Evidence.HA}
	}
	return New(members, inv.opts)
}
