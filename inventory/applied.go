package inventory

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

// Applied returns the inventory as it will be once the verified plans are
// deployed to the evaluated member. Standby observations retain their own
// configuration until another collection establishes HA synchronization. Requests answered one after another (a
// batch of tickets) are each designed on the changes before them, so
// objects are reused and rule IDs do not collide.
func (inv *Inventory) Applied(plans []ClusterPlan) (*Inventory, error) {
	return inv.AppliedContext(context.Background(), plans)
}

// AppliedContext checks every change against the running simulation before
// advancing it. A failed replay leaves the original inventory intact.
func (inv *Inventory) AppliedContext(ctx context.Context, plans []ClusterPlan) (*Inventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	at := inv.now()
	members := slices.Clone(inv.given)
	for _, cp := range plans {
		unchanged := cp.Plan != nil && cp.Plan.Status == design.StatusNoChange && cp.Plan.Verified &&
			len(cp.Plan.Changes)+len(cp.Plan.Unknown)+len(cp.Plan.Conflicts) == 0
		if !cp.boundTo(inv) || !unchanged && !cp.Plan.Ready() {
			return nil, fmt.Errorf("inventory: %s: incomplete change: %w", cp.Cluster, design.ErrPlanChanged)
		}
		name := cmp.Or(cp.Firewall, inv.Primary(cp.Cluster))
		i := slices.IndexFunc(members, func(m Member) bool { return m.Name == name && cmp.Or(m.Cluster, m.Name) == cp.Cluster })
		if i < 0 || name != inv.Primary(cp.Cluster) {
			return nil, fmt.Errorf("inventory: %q is not the evaluated member of %q", name, cp.Cluster)
		}
		fw, err := cp.Plan.ApplyVerifiedContext(ctx, members[i].Firewall, at)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", name, err)
		}
		if unchanged {
			continue // retain physical evidence for the unchanged member
		}
		members[i].Firewall = fw
		members[i].DeviceDNS = nil // The observation belongs to the physical baseline only.
		members[i].Evidence = Evidence{Source: "planned", Fingerprint: fw.Fingerprint(), HA: members[i].Evidence.HA}
	}
	return New(members, inv.opts)
}
