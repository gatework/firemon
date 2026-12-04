package cli

import (
	"cmp"

	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/firemon"

	"github.com/gatework/firemon/inventory"
)

type fleetMember struct {
	name, cluster        string
	active, roleDeclared bool
}

// warnInventory points out inventory mistakes that make answers wrong
// without failing: a bound zone the firewall does not have, several active
// members in a cluster, members of a cluster that bind differently.
func warnInventory(w io.Writer, fleet []fleetMember, members []inventory.Member, zones []inventory.ZoneBinding) {
	fws := map[string]*firemon.Firewall{}
	for _, m := range members {
		fws[m.Name] = m.Firewall
	}
	byMember := map[string][]string{}
	for _, z := range zones {
		if fw := fws[z.Firewall]; fw != nil && z.Zone != "" {
			if _, ok := fw.Zone(z.Zone); !ok {
				fmt.Fprintf(w, "提示：库存中 %s 绑定的区域 %s 在其快照中不存在，按该区域判定的结论可能不准\n", z.Firewall, z.Zone)
			}
		}
		key := fmt.Sprintf("%s %v %v %v", z.Zone, z.Protected, z.Networks, z.Exclude)
		byMember[z.Firewall] = append(byMember[z.Firewall], key)
	}
	active := map[string][]string{}
	first := map[string]string{}
	for _, fm := range fleet {
		c := cmp.Or(fm.cluster, fm.name)
		if fm.active {
			active[c] = append(active[c], fm.name)
		}
		keys := slices.Sorted(slices.Values(byMember[fm.name]))
		sig := strings.Join(keys, ";")
		if prev, ok := first[c]; !ok {
			first[c] = fm.name
		} else if other := strings.Join(slices.Sorted(slices.Values(byMember[prev])), ";"); sig != other {
			fmt.Fprintf(w, "提示：集群 %s 的成员 %s 与 %s 的区域绑定不一致，按主成员的判定\n", c, fm.name, prev)
		}
	}
	for _, c := range slices.Sorted(maps.Keys(active)) {
		if len(active[c]) > 1 {
			fmt.Fprintf(w, "提示：集群 %s 有多个 active 成员（%s），按名称取第一个\n", c, strings.Join(active[c], "、"))
		}
	}
}
