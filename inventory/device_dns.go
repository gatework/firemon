package inventory

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
)

// WithDeviceDNS adds observations to the exact physical members selected here.
// Binding to a cluster or falling back to its peer would change the evidence.
func (inv *Inventory) WithDeviceDNS(observations []firemon.DeviceDNS) (*Inventory, error) {
	if len(observations) == 0 {
		return nil, errors.New("inventory: missing device DNS evidence")
	}
	members := slices.Clone(inv.given)
	index := make(map[netip.Addr]int)
	for i, m := range members {
		if ip, err := netip.ParseAddr(m.Host); err == nil {
			ip = ip.Unmap()
			if _, exists := index[ip]; exists {
				index[ip] = -1
			} else {
				index[ip] = i
			}
		}
	}
	for _, obs := range observations {
		ip := obs.ManagementIP.Unmap()
		i, ok := index[ip]
		if !ok || i < 0 {
			return nil, errors.New("inventory: unknown, ambiguous or duplicate DNS member")
		}
		delete(index, ip)
		m := &members[i]
		records, err := obs.Bind(ip, m.Firewall)
		if err != nil {
			return nil, err
		}
		m.DeviceDNS = slices.Concat(m.DeviceDNS, records)
	}
	return New(members, inv.opts)
}
