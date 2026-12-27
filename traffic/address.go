package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"strings"
	"sync"

	"github.com/gatework/netops/v2/set"
	"github.com/gatework/netops/v2/set/ipset"
)

// ErrInvalidAddress reports invalid input or a set with no lossless text encoding.
var ErrInvalidAddress = errors.New("traffic: invalid address")

// AddressSet is an immutable set of IPv4 and IPv6 addresses. The zero value
// is empty. Firemon treats IPv4-mapped hosts and mapped prefixes of length
// 96 or greater as IPv4. The underlying ipset package keeps families distinct.
type AddressSet struct {
	ips ipset.Set
}

// AnyAddress returns the set of every IPv4 and IPv6 address.
func AnyAddress() AddressSet { return anyAddress() }

// AnyIPv4 returns the set of every IPv4 address.
func AnyIPv4() AddressSet { return anyIPv4() }

// AnyIPv6 returns the set of every IPv6 address.
func AnyIPv6() AddressSet { return anyIPv6() }

// These immutable sets are shared by all evaluation loops.
var (
	anyAddress = sync.OnceValue(func() AddressSet {
		return NewAddressSet(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	})
	anyIPv4 = sync.OnceValue(func() AddressSet { return NewAddressSet(netip.MustParsePrefix("0.0.0.0/0")) })
	anyIPv6 = sync.OnceValue(func() AddressSet { return NewAddressSet(netip.MustParsePrefix("::/0")) })
)

// IPv4MaskBits returns the prefix length of a contiguous dotted IPv4 mask.
// The mask is valid only if its leading ones and trailing zeros cover all bits.
func IPv4MaskBits(mask string) (int, bool) {
	addr, err := netip.ParseAddr(mask)
	if err != nil || !addr.Is4() {
		return 0, false
	}
	octets := addr.As4()
	value := binary.BigEndian.Uint32(octets[:])
	ones := bits.LeadingZeros32(^value)
	return ones, ones+bits.TrailingZeros32(value) == 32
}

// NewAddressSet returns the union of prefixes. Invalid prefixes are ignored.
// Callers that accept untrusted text use ParseAddressSet instead.
func NewAddressSet(prefixes ...netip.Prefix) AddressSet {
	var b ipset.Builder
	for _, p := range prefixes {
		if p.IsValid() {
			b.AddPrefix(unmapPrefix(p))
		}
	}
	return buildValid(&b)
}

// AddressRange returns the inclusive range from..to. Invalid, scoped, reversed
// or mixed-family endpoints after unmapping yield the empty set.
func AddressRange(from, to netip.Addr) AddressSet {
	if from.Zone() != "" || to.Zone() != "" {
		return AddressSet{}
	}
	ips, err := ipset.FromRange(from.Unmap(), to.Unmap())
	if err != nil {
		return AddressSet{}
	}
	return AddressSet{ips: ips}
}

// ParseAddressSet parses a comma-separated list of addresses ("10.0.0.1"),
// prefixes ("10.0.0.0/8"), ranges ("10.0.0.1-10.0.0.9") and the keyword
// "any". Empty items are ignored. An empty list or a scoped address is an error.
func ParseAddressSet(text string) (AddressSet, error) {
	var b ipset.Builder
	items := 0
	for item := range strings.SplitSeq(text, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		items++
		if !addAddressText(&b, item) {
			return AddressSet{}, fmt.Errorf("%w: item %d", ErrInvalidAddress, items)
		}
	}
	if items == 0 {
		return AddressSet{}, fmt.Errorf("%w: empty list", ErrInvalidAddress)
	}
	ips, err := b.Build()
	if err != nil {
		return AddressSet{}, ErrInvalidAddress
	}
	return AddressSet{ips: ips}, nil
}

// Union returns the addresses in s or o.
func (s AddressSet) Union(o AddressSet) AddressSet {
	return AddressSet{ips: s.ips.Union(o.ips)}
}

// UnionAll collects the sets and normalizes their ranges in one pass after sorting.
func UnionAll(sets ...AddressSet) AddressSet {
	switch len(sets) {
	case 0:
		return AddressSet{}
	case 1:
		return sets[0]
	case 2:
		return sets[0].Union(sets[1])
	}
	var b ipset.Builder
	for _, s := range sets {
		b.AddSet(s.ips)
	}
	return buildValid(&b)
}

// Intersect returns the addresses in both s and o.
func (s AddressSet) Intersect(o AddressSet) AddressSet {
	return AddressSet{ips: s.ips.Intersection(o.ips)}
}

// Subtract returns the addresses in s that are not in o.
func (s AddressSet) Subtract(o AddressSet) AddressSet {
	return AddressSet{ips: s.ips.Difference(o.ips)}
}

// IsEmpty reports whether s holds no address.
func (s AddressSet) IsEmpty() bool { return s.ips.IsEmpty() }

// Equal reports whether s and o hold the same addresses.
func (s AddressSet) Equal(o AddressSet) bool { return s.ips.Equal(o.ips) }

// SharesFamily reports whether a packet can use one address from each set
// without changing IP families.
func (s AddressSet) SharesFamily(o AddressSet) bool {
	v4, v6 := AnyIPv4(), AnyIPv6()
	return s.Overlaps(v4) && o.Overlaps(v4) || s.Overlaps(v6) && o.Overlaps(v6)
}

// Contains reports whether addr is in s. IPv4-mapped IPv6 addresses are
// treated as IPv4. Addresses with a zone never match.
func (s AddressSet) Contains(addr netip.Addr) bool {
	return addr.Zone() == "" && s.ips.Contains(addr.Unmap())
}

// ContainsSet reports whether every address of o is in s.
func (s AddressSet) ContainsSet(o AddressSet) bool { return s.ips.IsSuperset(o.ips) }

// Overlaps reports whether s and o share at least one address.
func (s AddressSet) Overlaps(o AddressSet) bool { return s.ips.Overlaps(o.ips) }

// Relation classifies s against o.
func (s AddressSet) Relation(o AddressSet) Relation {
	// The library reserves the old RelationOther value. Firemon has its own
	// persisted numbering, shared with service and traffic space relations.
	switch s.ips.Compare(o.ips) {
	case set.RelationEqual:
		return RelationEqual
	case set.RelationSuperset:
		return RelationSuperset
	case set.RelationSubset:
		return RelationSubset
	case set.RelationOverlap:
		return RelationOverlap
	case set.RelationDisjoint:
		return RelationDisjoint
	case set.RelationUnknown:
		return RelationUnset
	}
	return RelationUnset
}

// Prefixes returns the minimal list of prefixes covering s, in address order.
func (s AddressSet) Prefixes() []netip.Prefix { return s.ips.Prefixes() }

// Ranges returns an independent copy of the canonical ranges in address order.
func (s AddressSet) Ranges() []ipset.Range { return s.ips.Ranges() }

// Single returns the only address of s, or false when s is not one address.
func (s AddressSet) Single() (netip.Addr, bool) {
	lo, ok := s.ips.Min()
	hi, _ := s.ips.Max()
	if !ok || lo != hi {
		return netip.Addr{}, false
	}
	return lo, true
}

// String formats s canonically. Singletons use an address, aligned ranges use
// a prefix, other ranges use "from-to". Empty and full sets use "none" and "any".
func (s AddressSet) String() string {
	if s.IsEmpty() {
		return "none"
	}
	if s.Equal(AnyAddress()) {
		return "any"
	}
	return s.ips.String()
}

// MarshalText returns the String form or ErrInvalidAddress if reading it back
// would change the family of a computed IPv6 range.
func (s AddressSet) MarshalText() ([]byte, error) {
	for r := range s.ips.All() {
		if !r.From().Is4In6() && !r.To().Is4In6() {
			continue
		}
		// A wider prefix can end in mapped space and still decode as IPv6.
		// A mapped literal or a block entirely inside ::ffff:0:0/96 cannot.
		if p, ok := r.Prefix(); ok && p.Bits() < 96 {
			continue
		}
		return nil, fmt.Errorf("%w: mapped IPv6 range has no lossless encoding", ErrInvalidAddress)
	}
	return []byte(s.String()), nil
}

// UnmarshalText reads the canonical set representation used in reviewed plans.
func (s *AddressSet) UnmarshalText(text []byte) error {
	if string(text) == "none" {
		*s = AddressSet{}
		return nil
	}
	parsed, err := ParseAddressSet(string(text))
	if err == nil {
		*s = parsed
	}
	return err
}

// FormatRange writes r as an address, a prefix or "from-to".
func FormatRange(r ipset.Range) string { return r.String() }

// addAddressText checks the written families before unmapping. The builder
// also validates order and family after unmapping. A cross-family range must
// never silently cover hosts on both sides of the mapped IPv6 boundary.
func addAddressText(b *ipset.Builder, item string) bool {
	if strings.EqualFold(item, "any") {
		b.AddSet(AnyAddress().ips)
		return true
	}
	if strings.Contains(item, "%") {
		return false
	}
	if from, to, ok := strings.Cut(item, "-"); ok {
		lo, err := netip.ParseAddr(strings.TrimSpace(from))
		if err != nil {
			return false
		}
		hi, err := netip.ParseAddr(strings.TrimSpace(to))
		if err != nil || lo.BitLen() != hi.BitLen() {
			return false
		}
		b.AddRange(lo.Unmap(), hi.Unmap())
		return true
	}
	if strings.Contains(item, "/") {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return false
		}
		b.AddPrefix(unmapPrefix(p))
		return true
	}
	a, err := netip.ParseAddr(item)
	if err != nil {
		return false
	}
	b.AddAddr(a.Unmap())
	return true
}

// buildValid is used only with checked prefixes or already valid immutable sets.
func buildValid(b *ipset.Builder) AddressSet {
	ips, err := b.Build()
	if err != nil {
		panic("traffic: invalid internal address set")
	}
	return AddressSet{ips: ips}
}

// unmapPrefix turns an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/96+n) into
// the IPv4 prefix a.b.c.d/n.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if !p.Addr().Is4In6() || p.Bits() < 96 {
		return p
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
}
