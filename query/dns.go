package query

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon/traffic"
)

// DeviceDNSRecord describes the complete answer installed on this firewall
// at ObservedAt, valid until (but excluding) ExpiresAt. A newer observation
// supersedes the old one even when it expires earlier.
type DeviceDNSRecord struct {
	Name       string       `json:"name"`
	Addresses  []netip.Addr `json:"addresses"`
	ObservedAt time.Time    `json:"observed_at"`
	ExpiresAt  time.Time    `json:"expires_at"`
}

type dnsObservation struct {
	name       string
	ips        []netip.Addr
	addresses  traffic.AddressSet
	start, end time.Time
}

func observations(records []DeviceDNSRecord) []dnsObservation {
	var out []dnsObservation
	for _, r := range records {
		name := traffic.NormalizeDomain(r.Name)
		if name == "" || strings.Contains(name, "*") {
			continue
		}
		out = append(out, dnsObservation{name: name, ips: slices.Clone(r.Addresses), addresses: dnsAddresses(r.Addresses), start: r.ObservedAt, end: r.ExpiresAt})
	}
	return out
}

// atDNS binds only device observations. The client's lookup determines the
// packet destination and never fills in a missing device cache entry.
func (e *Engine) atDNS(at time.Time) *Engine {
	if len(e.deviceDNS) == 0 || !e.fw.Semantics().DeviceResolvedFQDN {
		return e
	}
	answers := make(map[string]traffic.AddressSet)
	latest := make(map[string]dnsObservation)
	for _, r := range e.deviceDNS {
		answers[r.name] = traffic.AddressSet{}
		prev, ok := latest[r.name]
		if r.start.IsZero() || at.Before(r.start) || ok && r.start.Before(prev.start) {
			continue
		}
		if ok && r.start.Equal(prev.start) && (!r.addresses.Equal(prev.addresses) || !r.end.Equal(prev.end)) {
			// Conflicting snapshots with the same timestamp are unusable.
			r.addresses = traffic.AddressSet{}
		}
		latest[r.name] = r
	}
	for name, r := range latest {
		if at.Before(r.end) && !r.addresses.IsEmpty() {
			answers[name] = r.addresses
		}
	}
	if len(answers) == 0 {
		return e
	}
	bound := New(e.fw.WithDeviceDNS(answers), Options{Now: e.now, MaxSpaces: e.max, MaxPaths: e.maxPaths, Schedules: e.schedules, Activity: e.activity})
	for _, name := range slices.Sorted(maps.Keys(latest)) {
		if !answers[name].IsEmpty() {
			bound.activeDNS = append(bound.activeDNS, latest[name])
		}
	}
	return bound
}

func (e *Engine) recordDNS(p *Path) {
	for _, r := range e.activeDNS {
		if r.addresses.Overlaps(p.Original.Src) || r.addresses.Overlaps(p.Original.Dst) || r.addresses.Overlaps(p.Translated.Dst) {
			p.DeviceDNS = append(p.DeviceDNS, DeviceDNSRecord{Name: r.name, Addresses: slices.Clone(r.ips), ObservedAt: r.start, ExpiresAt: r.end})
		}
	}
}
