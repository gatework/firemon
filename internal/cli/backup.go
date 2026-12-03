package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/parse"

	"os"

	"regexp"
	"slices"
	"strings"

	"errors"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

var (
	// haBase is the cluster part of "<base>-FW<nn>" or "<base>FW<nn>".
	haBase = regexp.MustCompile(`^(.+?)-?FW0*\d+$`)
)

// backupAddress reads the management address from a <name>-<IP>.txt backup label.
func backupAddress(filename string) string {
	name, ok := strings.CutSuffix(filename, ".txt")
	if !ok {
		return ""
	}
	for i := 1; i < len(name); i++ {
		if name[i] != '-' {
			continue
		}
		if _, err := netip.ParseAddr(name[i+1:]); err == nil {
			return name[i+1:]
		}
	}
	return ""
}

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
	topology, zones, err := o.backupTopology(members)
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
	if o.fleetProfile() == nil {
		if o.canSearchArchive(cmd) {
			o.read.Offline = true
			members, err := o.archivedFirewallMembers(cmd)
			if err != nil || members != nil {
				return members, err
			}
		}
		if cmd.CommandPath() == "firemon search" {
			return nil, &usageError{errors.New("还没有可查询的防火墙配置，请先运行 firemon collect")}
		}
		return nil, &usageError{errors.New("请用 --environment 指定环境，或用 --snapshot 选择已导入的配置")}
	}
	configs, targets, err := o.openFirewallFleet(cmd.Context(), o.topologyProfile != nil)
	if err != nil {
		return nil, err
	}
	out := make([]backupMember, 0, len(targets))
	for _, target := range targets {
		reader := *o
		reader.profile = o.fleetProfile()
		loaded, p, err := reader.loadDevice(cmd.Context(), configs, target.device)
		if err != nil {
			return nil, err
		}
		o.fleetEvidence = append(o.fleetEvidence, *reader.evidence)
		o.readErr = errors.Join(o.readErr, reader.readErr)
		out = append(out, backupMember{name: target.name, host: target.device.Mgmt.String(), loaded: loaded, platform: p, ha: loaded.Config.HAEnabled})
	}
	return out, nil
}

func (o *options) topologyEntries() ([]yamlfile.Firewall, error) {
	if o.topology != nil {
		return o.topology.Firewalls, nil
	}
	if o.inventoryFile == "" {
		return nil, nil
	}
	f, err := yamlfile.Load(o.inventoryFile)
	if err != nil {
		return nil, inventoryError(err, o.inventoryFile)
	}
	o.topology = f
	return f.Firewalls, nil
}

// backupTopology binds topology declarations to the physical member IDs used by the evidence source.
func (o *options) backupTopology(members []backupMember) (map[string]yamlfile.Firewall, []inventory.ZoneBinding, error) {
	entries, err := o.topologyEntries()
	if err != nil {
		return nil, nil, err
	}
	matched, err := matchBackupMembers(members, entries)
	if err != nil {
		return nil, nil, &usageError{err}
	}
	topology := make(map[string]yamlfile.Firewall, len(matched))
	var present yamlfile.File
	for i := range members {
		if fw, ok := matched[i]; ok {
			fw.Name = members[i].name
			topology[fw.Name] = fw
			present.Firewalls = append(present.Firewalls, fw)
		}
	}
	zones, err := present.ZoneBindings()
	return topology, zones, err
}

// matchBackupMembers includes the hostname found inside the configuration.
func matchBackupMembers(members []backupMember, entries []yamlfile.Firewall) (map[int]yamlfile.Firewall, error) {
	identities := make([]memberIdentity, 0, len(members))
	for _, m := range members {
		identity := memberIdentity{name: m.name, host: m.host}
		if m.loaded.Config != nil {
			identity.hostname = m.loaded.Config.Hostname
		}
		identities = append(identities, identity)
	}
	return matchTopologyMembers(identities, entries)
}

type memberIdentity struct{ name, host, hostname string }

func matchTopologyMembers(members []memberIdentity, entries []yamlfile.Firewall) (map[int]yamlfile.Firewall, error) {
	byAddr := make(map[netip.Addr]int, len(members))
	byName := make(map[string][]int, len(members))
	for i, m := range members {
		addr, err := netip.ParseAddr(m.host)
		if err != nil {
			return nil, fmt.Errorf("设备 %s 的管理 IP 无效：%w", m.name, err)
		}
		addr = addr.Unmap()
		if prev, ok := byAddr[addr]; ok {
			return nil, fmt.Errorf("管理 IP %s 对应多条设备记录 %s、%s，请核对管理地址", addr, members[prev].name, m.name)
		}
		byAddr[addr] = i
		short := strings.TrimSuffix(m.name, "-"+m.host)
		byName[short] = append(byName[short], i)
		if m.hostname != "" && m.hostname != short {
			byName[m.hostname] = append(byName[m.hostname], i)
		}
	}
	matched := make(map[int]yamlfile.Firewall, len(entries))
	for _, fw := range entries {
		i, found, err := resolveTopologyMember(fw, members, byAddr, byName)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if prev, ok := matched[i]; ok {
			return nil, fmt.Errorf("拓扑中的 %s 和 %s 重复登记同一台设备 %s", prev.Name, fw.Name, members[i].name)
		}
		matched[i] = fw
	}
	return matched, nil
}

func resolveTopologyMember(fw yamlfile.Firewall, members []memberIdentity, byAddr map[netip.Addr]int, byName map[string][]int) (int, bool, error) {
	name := strings.TrimSuffix(fw.Name, ".txt")
	suffix := backupAddress(name + ".txt")
	short := name
	if suffix != "" {
		short = strings.TrimSuffix(name, "-"+suffix)
	}
	candidates := byName[short]
	namedAddr, _ := netip.ParseAddr(cmp.Or(suffix, name))
	addr := namedAddr.Unmap()
	if fw.Host != "" {
		host, err := netip.ParseAddr(fw.Host)
		if err != nil {
			if len(candidates) == 0 && !namedAddr.IsValid() {
				return 0, false, nil // An unrelated entry may use a DNS name.
			}
			return 0, false, fmt.Errorf("清单设备 %s 的 host %q 无法核对管理 IP：%w", fw.Name, fw.Host, err)
		}
		if addr.IsValid() && addr != host.Unmap() {
			return 0, false, fmt.Errorf("清单设备 %s 的名称地址与 host %s 冲突", fw.Name, fw.Host)
		}
		addr = host.Unmap()
	}
	if addr.IsValid() {
		i, ok := byAddr[addr]
		if len(candidates) > 0 && (!ok || !slices.Contains(candidates, i)) {
			return 0, false, fmt.Errorf("清单设备 %s 的管理 IP %s 与同名记录冲突，请核对 %s", fw.Name, addr, members[candidates[0]].name)
		}
		return i, ok, nil
	}
	switch len(candidates) {
	case 0:
		return 0, false, nil
	case 1:
		return candidates[0], true, nil
	default:
		return 0, false, fmt.Errorf("清单设备 %s 对应多条同名记录（%s、%s），请用 host 指定管理 IP", fw.Name, members[candidates[0]].host, members[candidates[1]].host)
	}
}

// singleTopology restricts the declared zone bindings to the reviewed physical member.
func (o *options) singleTopology(name, host string) (string, []inventory.ZoneBinding, error) {
	entries, err := o.topologyEntries()
	if err != nil {
		return "", nil, err
	}
	var selected yamlfile.File
	if host != "" {
		matched, err := matchBackupMembers([]backupMember{{name: name, host: host}}, entries)
		if err != nil {
			return "", nil, &usageError{err}
		}
		if fw, ok := matched[0]; ok {
			name = fw.Name
			selected.Firewalls = append(selected.Firewalls, fw)
		}
	} else {
		for _, fw := range entries {
			if fw.Name == name {
				selected.Firewalls = append(selected.Firewalls, fw)
			}
		}
	}
	zones, err := selected.ZoneBindings()
	return name, zones, err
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

func countClusters(fleet []fleetMember) int {
	seen := map[string]bool{}
	for _, fm := range fleet {
		seen[cmp.Or(fm.cluster, fm.name)] = true
	}
	return len(seen)
}
