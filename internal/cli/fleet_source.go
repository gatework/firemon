package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

// fleetCluster is one cluster of the fleet as reviewed: the member it is
// evaluated on, with its platform, and every member named for operators.
type fleetCluster struct {
	Name     string
	Firewall *firemon.Firewall
	Platform bootstrap.Platform
	Devices  []inventory.Device // the evaluated member first
	expected []inventory.Device // physical roster before a device selector
	members  map[string]*firemon.Firewall
	// hitMembers includes the whole inventory, even for a filtered review.
	// A shared label maps to an empty name.
	hitMembers map[string]string
}

// Label names the cluster by its evaluated member.
func (c fleetCluster) Label() string {
	if len(c.Devices) > 0 {
		return c.Devices[0].Label()
	}
	return c.Name
}

// reviewTargets selects the explicitly requested device or the inventory clusters.
func (o *options) reviewTargets(cmd *cobra.Command, clusters []string) ([]fleetCluster, error) {
	if cmd.Flags().Changed("cluster") && len(clusters) == 0 {
		return nil, &usageError{errors.New("--cluster 需要集群名称")}
	}
	if !o.single() && (o.profile != nil || o.fixedSet != nil) {
		return o.fleetClusters(cmd, clusters)
	}
	if len(clusters) > 0 {
		return nil, &usageError{errors.New("--cluster 需要 --environment 设备环境或 --snapshot 固定快照；单台设备已由配置、快照或管理地址指定")}
	}
	loaded, platform, err := o.load(cmd.Context())
	if err != nil {
		return nil, err
	}
	name := cmp.Or(loaded.Config.Hostname, "firewall")
	device := inventory.Device{Name: name, Host: cmp.Or(loaded.Host, o.device.host), Evidence: loaded.Evidence, HA: loaded.Config.HAEnabled, Evaluated: true}
	return []fleetCluster{{Name: name, Firewall: loaded.Firewall, Platform: platform, Devices: []inventory.Device{device}}}, nil
}

// fleetClusters loads the fleet from a configuration backup directory or an
// inventory file with its snapshots, one entry per cluster in name order;
// only names the clusters to keep when not empty.
func (o *options) fleetClusters(cmd *cobra.Command, only []string) ([]fleetCluster, error) {
	inv, platforms, err := o.inventory(cmd)
	if err != nil {
		return nil, err
	}
	names := inv.Roster().Clusters()
	if len(names) == 0 {
		return nil, &usageError{errors.New("设备清单中没有可审查的防火墙")}
	}
	selected, err := selectClusters(names, only)
	if err != nil {
		return nil, err
	}
	var out []fleetCluster
	hitMembers := make(map[string]string)
	filtered := !o.read.Live && (len(o.read.Select) > 0 || len(o.read.Exclude) > 0)
	standbyReviews := make(map[string]bool)
	for _, name := range names {
		devices := inv.Devices(name)
		indexCounterAliases(hitMembers, devices)
		if len(selected) > 0 && !selected[name] {
			continue
		}
		target := o.reviewCluster(inv, name, devices, filtered)
		if target.Firewall != nil {
			target.Platform, target.hitMembers = platforms[target.Devices[0].Name], hitMembers
			out = append(out, target)
			standbyReviews[name] = !target.Devices[0].Evaluated
		}
	}
	for _, gap := range inv.CoverageGaps() {
		if standbyReviews[gap.ClusterID] && gap.Reason == inventory.MissingActiveMember {
			continue // This explicit offline inspection has an observed member to show.
		}
		if gap.ClusterID == "" || len(selected) == 0 || selected[gap.ClusterID] {
			o.fleetReviewGaps = append(o.fleetReviewGaps, gap)
		}
	}
	return out, nil
}

func (o *options) reviewCluster(inv *inventory.Inventory, name string, roster []inventory.Device, filtered bool) fleetCluster {
	target := fleetCluster{Name: name, Firewall: inv.Firewall(name), members: make(map[string]*firemon.Firewall, len(roster))}
	for _, d := range roster {
		m := inv.MemberFirewall(d.Name)
		if m == nil {
			id := cmp.Or(d.ID, d.Name)
			if !filtered || slices.Contains(o.missingConfigs, id) {
				o.fleetReviewGaps = append(o.fleetReviewGaps, inventory.CoverageGap{ClusterID: name, Member: id, Reason: "missing_configuration"})
			}
			if filtered {
				continue
			}
		}
		target.Devices = append(target.Devices, d)
		target.members[d.Name] = m
	}
	if filtered && len(target.Devices) < len(roster) {
		target.expected = roster
	}
	if filtered && target.Firewall == nil && len(target.Devices) > 0 {
		target.Firewall = target.members[target.Devices[0].Name]
	}
	return target
}

func indexCounterAliases(hitMembers map[string]string, devices []inventory.Device) {
	_, physical := physicalMembers(devices, nil)
	for _, d := range devices {
		for _, key := range [...]string{d.Name, d.Evidence.Snapshot} {
			if key == "" {
				continue
			}
			if owner, exists := hitMembers[key]; exists && owner != physical[d.Name] {
				hitMembers[key] = ""
			} else {
				hitMembers[key] = physical[d.Name]
			}
		}
	}
}

// Physical aliases share an observation. Without a recorded management
// address, the operator's distinct inventory member names identify the roster.
func physicalMembers(devices []inventory.Device, observed map[string]string) ([]string, map[string]string) {
	members := make([]string, 0, len(devices))
	byHost := make(map[string]string, len(devices))
	aliases := make(map[string]string, len(devices))
	for _, d := range devices {
		host, _ := filestore.BindHost("", cmp.Or(d.Host, observed[d.Name]))
		if host != "" {
			if first, found := byHost[host]; found {
				aliases[d.Name] = first
				continue
			}
			byHost[host] = d.Name
		}
		aliases[d.Name] = d.Name
		members = append(members, d.Name)
	}
	return members, aliases
}

// eachParallel runs work on every index, as many at once as there are
// CPUs; results go to their own index, so the order stays the input's.
func eachParallel(ctx context.Context, n int, work func(i int) error) error {
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	errs := make([]error, n)
	var wg sync.WaitGroup
dispatch:
	for i := range n {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}
		wg.Go(func() {
			defer func() { <-sem }()
			if ctx.Err() == nil {
				errs[i] = work(i)
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// selectClusters prefers an exact inventory name. A case-insensitive alias
// must identify one cluster so that a follow-up cannot act on a second target.
func selectClusters(names, requested []string) (map[string]bool, error) {
	selected := make(map[string]bool, len(requested))
	for _, want := range requested {
		if slices.Contains(names, want) {
			selected[want] = true
			continue
		}
		var match string
		for _, name := range names {
			if strings.EqualFold(name, want) {
				if match != "" {
					return nil, &usageError{fmt.Errorf("--cluster %q 对应多个集群，请使用设备清单中准确的大小写", want)}
				}
				match = name
			}
		}
		if match == "" {
			return nil, &usageError{fmt.Errorf("--cluster %q 不在设备清单中", want)}
		}
		selected[match] = true
	}
	return selected, nil
}
