package cli

import (
	"cmp"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/inventory"
)

// reviewCounters attributes each counter collection to the appropriate
// inventory member before calculating the cluster's common window.
func (o *options) reviewCounters(cmd *cobra.Command, f convergeFlags, targets []fleetCluster, at time.Time) ([]*hits.Snapshot, error) {
	out := make([]*hits.Snapshot, len(targets))
	owners := counterOwners(targets)
	if f.hitsFile != "" {
		return o.reviewImportedCounters(cmd, f.hitsFile, targets, owners, at)
	}
	if o.fixedSet == nil && o.profile == nil {
		for i, t := range targets {
			if len(t.Devices) > 1 || (len(t.Devices) == 1 && t.Devices[0].HA) {
				out[i] = clusterCounters(t, at)
			}
		}
		return out, nil
	}
	for i, t := range targets {
		var snapshots []hits.Snapshot
		for j, d := range t.Devices {
			key := cmp.Or(d.Evidence.Snapshot, d.Name)
			s, err := filestore.ReadLatestHits(cmd.Context(), o.store, key, netconnector.PrivateFiles{})
			if errors.Is(err, filestore.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			owner, found := owners[s.Firewall]
			// An archive recorded before any baseline was selected cannot be
			// bound retrospectively to a potentially reused rule ID.
			if found && owner == (hitOwner{cluster: i, member: j}) && s.Fingerprint != "" && matchesHitMember(s, t, d) {
				s.Firewall = d.Name
				snapshots = append(snapshots, s)
			}
		}
		out[i] = clusterCounters(t, at, snapshots...)
	}
	return out, nil
}

func (o *options) reviewImportedCounters(cmd *cobra.Command, path string, targets []fleetCluster, owners map[string]hitOwner, at time.Time) ([]*hits.Snapshot, error) {
	s, err := o.readHitFile("", path)
	if err != nil {
		return nil, err
	}
	// A cluster-specific follow-up can reuse the original fleet-wide file.
	// Counters for a known, unselected member contribute to no selected cluster.
	if _, selected := owners[s.Firewall]; !selected && len(targets) > 0 && targets[0].hitMembers[s.Firewall] != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "计数文件属于审查范围外的成员 %s，本次审查没有使用该文件中的计数\n", s.Firewall)
		out := make([]*hits.Snapshot, len(targets))
		for i, t := range targets {
			out[i] = clusterCounters(t, at)
		}
		return out, nil
	}
	return importedCounters(targets, owners, s, at)
}

// importedCounters accepts an unnamed file only for a single member. A
// named import must identify exactly one inventory member in the selection.
func importedCounters(targets []fleetCluster, owners map[string]hitOwner, snap hits.Snapshot, at time.Time) ([]*hits.Snapshot, error) {
	if snap.Firewall == "" {
		if len(targets) != 1 || len(targets[0].Devices) != 1 {
			return nil, &usageError{errors.New("多台设备的命中计数必须用 firewall 字段标明成员名称")}
		}
		snap.Firewall = targets[0].Devices[0].Name
	}
	owner, found := owners[snap.Firewall]
	if !found || owner.cluster < 0 {
		return nil, &usageError{fmt.Errorf("计数 %s 无法唯一对应本次审查的设备成员", snap.Firewall)}
	}
	t := targets[owner.cluster]
	member := t.Devices[owner.member]
	fw := cmp.Or(t.members[member.Name], t.Firewall)
	if snap.VirtualSystem != nil && fw != nil && !snap.MatchesVirtualSystem(fw.VirtualSystem()) {
		return nil, &usageError{fmt.Errorf("成员 %s 的计数属于虚拟系统 %s，审查配置使用 %s", member.Name, cmp.Or(*snap.VirtualSystem, "（默认）"), cmp.Or(fw.VirtualSystem(), "（默认）"))}
	}
	if !matchesHitMember(snap, t, member) {
		return nil, &usageError{fmt.Errorf("成员 %s 的计数与审查配置的设备地址、厂商或指纹不符", member.Name)}
	}
	out := make([]*hits.Snapshot, len(targets))
	snap.Firewall = member.Name
	for i, t := range targets {
		if i == owner.cluster {
			out[i] = clusterCounters(t, at, snap)
		} else {
			out[i] = clusterCounters(t, at)
		}
	}
	return out, nil
}

func matchesHitMember(s hits.Snapshot, t fleetCluster, member inventory.Device) bool {
	_, err := filestore.BindHost(member.Host, s.Host)
	fw := cmp.Or(t.members[member.Name], t.Firewall)
	return err == nil && fw != nil && s.MatchesVirtualSystem(fw.VirtualSystem()) && s.MatchesConfig(t.Platform.Vendor, member.Evidence.Fingerprint)
}

func clusterCounters(t fleetCluster, at time.Time, snaps ...hits.Snapshot) *hits.Snapshot {
	observed := make(map[string]string, len(snaps))
	for _, s := range snaps {
		observed[s.Firewall] = s.Host
	}
	members, aliases := physicalMembers(t.Devices, observed)
	for i, s := range snaps {
		if member := t.members[s.Firewall]; member != nil {
			snaps[i].Counters = s.CountersFor(member, t.Firewall)
		}
		snaps[i].Firewall = aliases[s.Firewall]
	}
	merged := hits.MergeAt(at, t.Name, members, snaps...)
	if len(t.expected) > 0 || len(members) == 1 && (len(t.Devices) > 1 || t.Devices[0].HA) {
		merged.RosterIncomplete = true
	}
	return &merged
}

type hitOwner struct {
	cluster int
	member  int
}

// counterOwners accepts a physical member name or its inventory snapshot
// alias. A label shared anywhere in the inventory remains ambiguous.
func counterOwners(targets []fleetCluster) map[string]hitOwner {
	owners := make(map[string]hitOwner)
	for i, t := range targets {
		for j, d := range t.Devices {
			owner := hitOwner{cluster: i, member: j}
			for _, key := range []string{d.Name, d.Evidence.Snapshot} {
				if key == "" {
					continue
				}
				if t.hitMembers != nil && t.hitMembers[key] == "" {
					owners[key] = hitOwner{cluster: -1}
					continue
				}
				// The inventory already established a single physical
				// owner. Several aliases can select its same collection.
				if _, exists := owners[key]; !exists {
					owners[key] = owner
				}
			}
		}
	}
	return owners
}
