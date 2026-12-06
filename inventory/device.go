package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Evidence identifies the configuration used to evaluate a device. A file
// import has an import time; only a device observation has a collection time.
type Evidence struct {
	SnapshotID  string    `json:"snapshot_id,omitempty"`
	Persistence string    `json:"persistence,omitempty"`
	Source      string    `json:"source"`
	Snapshot    string    `json:"snapshot,omitempty"`
	File        string    `json:"file,omitempty"`
	CollectedAt time.Time `json:"collected_at,omitzero"`
	ImportedAt  time.Time `json:"imported_at,omitzero"`
	Fingerprint string    `json:"fingerprint"`
}

func (m Member) evidence() (Evidence, error) {
	if m.Firewall == nil || m.Name == "" {
		return Evidence{}, errors.New("inventory: member name and firewall required")
	}
	if m.Evidence.Fingerprint != "" && m.Evidence.Fingerprint != m.Firewall.Fingerprint() {
		return Evidence{}, fmt.Errorf("inventory: %s: evidence fingerprint differs from firewall", m.Name)
	}
	ev := m.Evidence
	ev.Fingerprint = m.Firewall.Fingerprint()
	ev.Source = cmp.Or(ev.Source, "model")
	return ev, nil
}

// Device identifies one member to an operator: its name and management
// address, the way tickets and change windows name firewalls.
type Device struct {
	// Name is the member name; Host its management address, empty when
	// unknown.
	Name string `json:"name"`
	Host string `json:"host,omitempty"`
	// HA identifies a configured cluster member, including a one-member inventory.
	HA bool `json:"ha,omitempty"`
	// DeclaredRole comes from the management topology.
	DeclaredRole MemberRole `json:"declared_role,omitempty"`
	// Evaluated marks the member whose configuration supplied the cluster's results.
	Evaluated bool     `json:"evaluated,omitempty"`
	Evidence  Evidence `json:"evidence,omitzero"`
}

// Label writes "LAB-EDGE-FW01(192.0.2.10)": the name without a trailing
// "-<address>" (backup file names carry it) and the address in brackets.
func (d Device) Label() string {
	host := d.Host
	name := d.Name
	if host == "" {
		if i := strings.LastIndexByte(name, '-'); i > 0 {
			if a, err := netip.ParseAddr(name[i+1:]); err == nil {
				host = a.String()
			}
		}
	}
	if host == "" {
		return name
	}
	name = strings.TrimSuffix(name, "-"+host)
	return name + "(" + host + ")"
}

// Devices returns the members of a cluster, the evaluated one first.
func (inv *Inventory) Devices(cluster string) []Device {
	p := inv.primary(cluster)
	var out []Device
	for _, entry := range inv.roster.Members(cluster) {
		m := inv.byName[entry.Name]
		d := Device{Name: m.name, Host: m.host, HA: m.ha, DeclaredRole: entry.DeclaredRole, Evaluated: p == m, Evidence: m.evidence}
		if d.Evaluated {
			out = append([]Device{d}, out...)
			continue
		}
		out = append(out, d)
	}
	return out
}

// EvaluatedMember returns the member whose configuration established this crossing.
func (c *Crossing) EvaluatedMember() Device {
	if len(c.Devices) > 0 {
		return c.Devices[0]
	}
	return Device{Name: cmp.Or(c.Firewall, c.Cluster), Evaluated: true}
}
