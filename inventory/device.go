package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/firemon"
)

// HAObservation describes a role confirmed on the configuration's device session.
type HAObservation struct {
	Role       firemon.HARole `json:"role,omitempty"`
	ObservedAt time.Time      `json:"observed_at,omitzero"`
}

// Valid reports whether the role and observation time are available.
func (h HAObservation) Valid() bool {
	return !h.ObservedAt.IsZero() && (h.Role == firemon.HARoleActive || h.Role == firemon.HARoleStandby)
}

// Evidence identifies the configuration used to evaluate a device. A file
// import has an import time; only a device observation has a collection time.
type Evidence struct {
	SnapshotID  string        `json:"snapshot_id,omitempty"`
	Persistence string        `json:"persistence,omitempty"`
	Source      string        `json:"source"`
	Snapshot    string        `json:"snapshot,omitempty"`
	File        string        `json:"file,omitempty"`
	CollectedAt time.Time     `json:"collected_at,omitzero"`
	ImportedAt  time.Time     `json:"imported_at,omitzero"`
	Fingerprint string        `json:"fingerprint"`
	HA          HAObservation `json:"ha_observation,omitzero"`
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
	ID string `json:"id,omitempty"`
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
		d := Device{ID: entry.DeviceID, Name: entry.Name, Host: entry.Host, DeclaredRole: entry.DeclaredRole,
			HA: entry.Cluster != "" || entry.DeclaredRole != RoleUnspecified, Evidence: Evidence{HA: entry.ObservedHA}}
		if m != nil {
			d.Host, d.HA, d.Evaluated, d.Evidence = m.host, m.ha, p == m, m.evidence
		}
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
