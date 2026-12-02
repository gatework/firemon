package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/parse"

	"os"

	"regexp"
	"slices"
	"strings"

	"errors"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

var (
	// haBase is the cluster part of "<base>-FW<nn>" or "<base>FW<nn>".
	haBase = regexp.MustCompile(`^(.+?)-?FW0*\d+$`)
)

type backupConfig struct {
	text, zone string
	vendor     firemon.Vendor
}

// readBackup identifies the same bytes that will be parsed and archived.
func readBackup(ctx context.Context, path string) (backupConfig, error) {
	if err := ctx.Err(); err != nil {
		return backupConfig{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return backupConfig{}, err
	}
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(f, parse.DefaultMaxBytes+1))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return backupConfig{}, ctxErr
	}
	if err != nil {
		return backupConfig{}, err
	}
	config := backupConfig{text: string(raw)}
	config.vendor, config.zone = bootstrap.IdentifyConfig(config.text)
	// Large files belonging to other network equipment can be skipped in
	// a mixed directory. Supported configurations must be complete.
	if len(raw) > parse.DefaultMaxBytes && config.vendor.Valid() {
		return backupConfig{}, &parse.LimitError{Resource: "bytes", Limit: parse.DefaultMaxBytes, Observed: len(raw)}
	}
	return config, nil
}

// isDir reports whether path is a directory.
func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// backupMember is one firewall configuration of a backup directory.
type backupMember struct {
	name, host string
	loaded     workflow.Loaded
	platform   bootstrap.Platform
	ha         bool
}

// inventory binds the selected firewall models to HA clusters and zone ownership.
func (o *options) inventory(cmd *cobra.Command) (*inventory.Inventory, map[string]bootstrap.Platform, error) {
	members, err := o.firewallMembers(cmd)
	if err != nil {
		return nil, nil, err
	}
	topology, zones, err := o.backupTopology()
	if err != nil {
		return nil, nil, err
	}
	clusters := pairByName(members, topology)
	fleet := make([]fleetMember, 0, len(members))
	invMembers := make([]inventory.Member, 0, len(members))
	platforms := map[string]bootstrap.Platform{}
	described := 0
	for _, m := range members {
		fm := fleetMember{name: m.name, cluster: clusters[m.name]}
		if fw, ok := topology[m.name]; ok {
			described++
			fm.active, fm.roleDeclared = fw.Active(), fw.Role != ""
		}
		fleet = append(fleet, fm)
		platforms[m.name] = m.platform
		invMembers = append(invMembers, inventory.Member{
			Name: m.name, Cluster: fm.cluster, Firewall: m.loaded.Firewall, Naming: m.platform.Naming, Active: fm.active, Host: m.host, Capabilities: m.platform.Capabilities, Evidence: m.loaded.Evidence, RoleDeclared: fm.roleDeclared,
		})
	}
	// Bindings of firewalls the backup does not hold do not apply.
	zones = slices.DeleteFunc(zones, func(z inventory.ZoneBinding) bool { return !hasMember(members, z.Firewall) })
	if described < len(members) {
		p := &printer{w: cmd.ErrOrStderr()}
		p.f("提示：从设备证据载入 %d 台防火墙（%d 个集群）；设备清单文件描述其中 %d 台的区域绑定，其余按各自路由判定归属\n",
			len(members), countClusters(fleet), described)
		if p.err != nil {
			return nil, nil, p.err
		}
	}
	warnInventory(cmd.ErrOrStderr(), fleet, invMembers, zones)
	inv, err := inventory.New(invMembers, inventory.Options{Now: o.deps.Now, Zones: zones})
	return inv, platforms, err
}

// firewallMembers reads the pinned set or the current environment with the same selectors.
func (o *options) firewallMembers(cmd *cobra.Command) ([]backupMember, error) {
	if o.fixedSet != nil {
		rows, err := o.fixedMembers()
		if err != nil {
			return nil, err
		}
		out := make([]backupMember, 0, len(rows))
		for _, m := range rows {
			loaded, p, err := o.readMember(cmd.Context(), m.Device.Mgmt)
			if err != nil {
				return nil, err
			}
			o.fleetEvidence = append(o.fleetEvidence, fixedEvidence(o.fixedSet, m, loaded))
			out = append(out, backupMember{name: m.Device.ID, host: m.Device.Mgmt.String(), loaded: loaded, platform: p, ha: loaded.Config.HAEnabled})
		}
		return out, nil
	}
	if o.profile == nil {
		return nil, &usageError{errors.New("请用 --environment 指定环境，或用 --snapshot 选择已导入的配置")}
	}
	env := o.deps.layout()
	configs, err := netconnector.OpenConfigurations(cmd.Context(), env, *o.profile)
	if err != nil {
		return nil, err
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	var out []backupMember
	for _, d := range configs.Inventory.Select(sel) {
		if !filter.Match(d) {
			continue
		}
		reader := *o
		loaded, p, err := reader.loadDevice(cmd.Context(), configs, d)
		if err != nil {
			return nil, err
		}
		o.fleetEvidence = append(o.fleetEvidence, *reader.evidence)
		o.readErr = errors.Join(o.readErr, reader.readErr)
		out = append(out, backupMember{name: d.ID, host: d.Mgmt.String(), loaded: loaded, platform: p, ha: loaded.Config.HAEnabled})
	}
	if len(out) == 0 {
		return nil, &usageError{errors.New("所选环境中没有匹配的防火墙")}
	}
	return out, nil
}

// backupTopology reads the configured inventory file, when it is a file,
// for the clusters, roles and zone bindings of the firewalls it names.
func (o *options) backupTopology() (map[string]yamlfile.Firewall, []inventory.ZoneBinding, error) {
	path := o.inventoryFile
	if path == "" || isDir(path) {
		return nil, nil, nil
	}
	f, err := yamlfile.Load(path)
	if err != nil {
		return nil, nil, inventoryError(err, path)
	}
	zones, err := f.ZoneBindings()
	if err != nil {
		return nil, nil, err
	}
	out := make(map[string]yamlfile.Firewall, len(f.Firewalls))
	for _, fw := range f.Firewalls {
		out[fw.Name] = fw
	}
	return out, zones, nil
}

// singleTopology restricts the declared zone bindings to the reviewed physical member.
func (o *options) singleTopology(name, host string) (string, []inventory.ZoneBinding, error) {
	roster, zones, err := o.backupTopology()
	if err != nil {
		return "", nil, err
	}
	if host != "" {
		var matched string
		for _, member := range roster {
			if member.Host != host {
				continue
			}
			if matched != "" {
				return "", nil, &usageError{fmt.Errorf("拓扑中有多台设备使用管理地址 %s", host)}
			}
			matched = member.Name
		}
		name = cmp.Or(matched, name)
		if member := roster[name]; member.Host != "" && member.Host != host {
			return "", nil, &usageError{fmt.Errorf("拓扑设备 %s 的管理地址与 --host 不符", name)}
		}
	}
	return name, slices.DeleteFunc(zones, func(z inventory.ZoneBinding) bool { return z.Firewall != name }), nil
}

// pairByName returns each member's cluster: the inventory file's when it
// names the member, otherwise "<base>" shared by the HA members whose names
// differ only in the firewall number, otherwise none.
func pairByName(members []backupMember, topology map[string]yamlfile.Firewall) map[string]string {
	bases := map[string][]string{}
	for _, m := range members {
		if _, ok := topology[m.name]; ok || !m.ha {
			continue
		}
		host := strings.TrimSuffix(m.name, "-"+m.host)
		if b := haBase.FindStringSubmatch(host); b != nil {
			bases[b[1]] = append(bases[b[1]], m.name)
		}
	}
	out := map[string]string{}
	for base, names := range bases {
		if len(names) < 2 {
			continue
		}
		for _, n := range names {
			out[n] = base
		}
	}
	for name, fw := range topology {
		out[name] = fw.Cluster
	}
	return out
}

func hasMember(members []backupMember, name string) bool {
	return slices.ContainsFunc(members, func(m backupMember) bool { return m.name == name })
}

func countClusters(fleet []fleetMember) int {
	seen := map[string]bool{}
	for _, fm := range fleet {
		seen[cmp.Or(fm.cluster, fm.name)] = true
	}
	return len(seen)
}
