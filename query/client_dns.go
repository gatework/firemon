package query

import (
	"net/netip"
	"strings"

	"github.com/gatework/firemon/traffic"
)

// MissingResolution reports a missing required answer or a malformed
// supplied answer. An absent optional answer can still be routed by name.
func (r Request) MissingResolution(domain string) bool {
	if domain == "" {
		return false
	}
	return r.clientAnswer(domain).missing(domain, r.RequireResolvedDomains)
}

func invalidDNSAddress(a netip.Addr) bool { return !a.IsValid() || a.Zone() != "" }

// DomainAddresses returns the complete DNS answer or an empty set.
func (r Request) DomainAddresses(domain string) traffic.AddressSet {
	return r.clientAnswer(domain).addresses
}

type clientAnswer struct {
	addresses traffic.AddressSet
	present   bool
	invalid   bool
}

func (a clientAnswer) missing(domain string, required bool) bool {
	return a.invalid || traffic.NormalizeDomain(domain) == "" ||
		required && a.addresses.IsEmpty() && !strings.Contains(domain, "*")
}

// merge compares complete address sets. Two different snapshots cannot
// be combined into an answer that the client never received.
func (a clientAnswer) merge(ips []netip.Addr) clientAnswer {
	addresses := dnsAddresses(ips)
	if a.invalid || len(ips) > 0 && addresses.IsEmpty() || a.present && !a.addresses.Equal(addresses) {
		return clientAnswer{invalid: true}
	}
	return clientAnswer{addresses: addresses, present: true}
}

func (r Request) clientAnswer(domain string) clientAnswer {
	key := traffic.NormalizeDomain(domain)
	var answer clientAnswer
	for name, ips := range r.Resolved {
		if traffic.NormalizeDomain(name) == key {
			answer = answer.merge(ips)
		}
	}
	return answer
}

// Index once for a query, which can visit each domain for many applications.
func (r Request) clientAnswers() map[string]clientAnswer {
	answers := make(map[string]clientAnswer, len(r.Resolved))
	for name, ips := range r.Resolved {
		key := traffic.NormalizeDomain(name)
		answers[key] = answers[key].merge(ips)
	}
	return answers
}

func dnsAddresses(ips []netip.Addr) traffic.AddressSet {
	prefixes := make([]netip.Prefix, 0, len(ips))
	for _, a := range ips {
		if invalidDNSAddress(a) {
			return traffic.AddressSet{}
		}
		a = a.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	return traffic.NewAddressSet(prefixes...)
}
