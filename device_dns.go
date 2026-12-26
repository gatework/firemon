package firemon

import (
	"errors"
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

// Valid reports whether a complete observation can be used as positive or
// negative evidence. Never discard just one invalid address from an answer.
func (r DeviceDNSRecord) Valid() bool {
	name := traffic.NormalizeDomain(r.Name)
	if name == "" || strings.ContainsAny(name, "* \t\r\n") || r.ObservedAt.IsZero() || !r.ExpiresAt.After(r.ObservedAt) || len(r.Addresses) == 0 {
		return false
	}
	for _, ip := range r.Addresses {
		if !ip.IsValid() || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
			return false
		}
	}
	return true
}

// DeviceDNS binds the observed FQDN cache to one physical policy view.
// Fingerprint is the configuration model fingerprint, not the raw file hash.
type DeviceDNS struct {
	ManagementIP  netip.Addr        `json:"management_ip"`
	VirtualSystem string            `json:"virtual_system"`
	Fingerprint   string            `json:"fingerprint"`
	Records       []DeviceDNSRecord `json:"records"`
}

// Bind returns a detached copy for this member or rejects the entire input.
func (d DeviceDNS) Bind(ip netip.Addr, fw *Firewall) ([]DeviceDNSRecord, error) {
	if fw == nil || !ip.IsValid() || ip.Zone() != "" || d.ManagementIP.Unmap() != ip.Unmap() || d.Fingerprint != fw.Fingerprint() || fw.VirtualSystem() != d.VirtualSystem || !fw.Semantics().DeviceResolvedFQDN {
		return nil, errors.New("firemon: device DNS does not match the member, policy view or configuration")
	}
	if len(d.Records) == 0 {
		return nil, errors.New("firemon: empty device DNS observation")
	}
	out := slices.Clone(d.Records)
	for i, r := range out {
		if !r.Valid() {
			return nil, errors.New("firemon: invalid device DNS record")
		}
		out[i].Addresses = slices.Clone(r.Addresses)
	}
	return out, nil
}
