package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/netops/parse"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

// haBase is the cluster part of "<base>-FW<nn>" or "<base>FW<nn>".
var haBase = regexp.MustCompile(`^(.+?)-?FW0*\d+$`)

// backupAddress extracts the IP from "<name>-<IP>.txt". Both names and
// IPv6 interface scopes may contain a hyphen.
func backupAddress(filename string) string {
	name, ok := strings.CutSuffix(filename, ".txt")
	if !ok {
		return ""
	}
	for i := 1; i < len(name); i++ {
		if name[i] == '-' {
			if _, err := netip.ParseAddr(name[i+1:]); err == nil {
				return name[i+1:]
			}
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
	name, file, host string
	loaded           workflow.Loaded
	platform         bootstrap.Platform
	ha               bool
}

// backupInventory builds the inventory from a configuration backup
// directory instead of the snapshot store: every Hillstone and PAN-OS
// configuration in it is a member. The configured inventory file (settings
// or $FIREMON_INVENTORY), when there is one, supplies clusters, active
// members and zone bindings for the firewalls it names; the others pair
// into HA clusters by name ("X-FW01" with "X-FW02") when their
// configuration runs HA, and own the networks their routes reach.
func (o *options) backupInventory(cmd *cobra.Command, dir string) (*inventory.Inventory, map[string]bootstrap.Platform, error) {
	members, err := o.backupMembers(cmd, dir)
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
		fm := fleetMember{name: m.name, snapshot: m.name, cluster: clusters[m.name]}
		if fw, ok := topology[m.name]; ok {
			described++
			fm.active, fm.roleDeclared = fw.Active(), fw.Role != ""
		}
		fleet = append(fleet, fm)
		platforms[m.name] = m.platform
		invMembers = append(invMembers, inventory.Member{
			Name: m.name, Cluster: fm.cluster, Firewall: m.loaded.Firewall, Naming: m.platform.Naming, Active: fm.active, Host: m.host, Capabilities: m.platform.Capabilities,
			Evidence: m.loaded.Evidence, RoleDeclared: fm.roleDeclared,
		})
	}
	// Bindings of firewalls the backup does not hold do not apply.
	zones = slices.DeleteFunc(zones, func(z inventory.ZoneBinding) bool { return !hasMember(members, z.Firewall) })
	p := &printer{w: cmd.ErrOrStderr()}
	p.f("提示：从备份目录 %s 载入 %d 台防火墙（%d 个集群）；设备清单文件描述其中 %d 台的区域绑定，其余按各自路由判定归属\n",
		dir, len(members), countClusters(fleet), described)
	if p.err != nil {
		return nil, nil, p.err
	}
	warnInventory(cmd.ErrOrStderr(), fleet, invMembers, zones)
	inv, err := inventory.New(invMembers, inventory.Options{Now: o.deps.Now, Zones: zones})
	return inv, platforms, err
}

// backupMembers parses every firewall configuration of dir, ordered by
// name. Files of other vendors (switches, controllers) are skipped.
func (o *options) backupMembers(cmd *cobra.Command, dir string) ([]backupMember, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, &usageError{fmt.Errorf("读取备份目录 %s 失败：%w", dir, err)}
	}
	book, err := o.serviceBook()
	if err != nil {
		return nil, err
	}
	var out []backupMember
	for _, e := range entries {
		host := backupAddress(e.Name())
		if host == "" || !e.Type().IsRegular() {
			continue
		}
		if err := cmd.Context().Err(); err != nil {
			return nil, err
		}
		path := filepath.Join(dir, e.Name())
		config, err := readBackup(cmd.Context(), path)
		if err != nil {
			return nil, fmt.Errorf("读取备份 %s：%w", e.Name(), err)
		}
		if !config.vendor.Valid() {
			continue
		}
		p, err := platformFor(config.vendor, o.effectiveZone(config.zone), book)
		if err != nil {
			return nil, err
		}
		loaded, err := (workflow.Source{Platform: p, File: path}).Parse(cmd.Context(), config.text)
		if err != nil {
			return nil, fmt.Errorf("备份 %s 解析失败：%w", e.Name(), err)
		}
		out = append(out, backupMember{
			name: strings.TrimSuffix(e.Name(), ".txt"), file: path, host: host, loaded: loaded, platform: p,
			ha: loaded.Config.HAEnabled,
		})
	}
	if len(out) == 0 {
		return nil, &usageError{fmt.Errorf("备份目录 %s 中没有 Hillstone 或 PAN-OS 的配置（文件名应为 <名称>-<IP>.txt）", dir)}
	}
	slices.SortFunc(out, func(a, b backupMember) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// backupTopology reads the configured inventory file, when it is a file,
// for the clusters, roles and zone bindings of the firewalls it names.
func (o *options) backupTopology() (map[string]yamlfile.Firewall, []inventory.ZoneBinding, error) {
	path := o.inventoryFile
	if path == "" {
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
