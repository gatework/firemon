package hillstone

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// addressDraft collects one StoneOS address book entry across its forward
// declaration and definition. StoneOS has no separate group type: an
// address with member lines becomes a firemon.AddressGroup.
type addressDraft struct {
	name        string
	description string
	entries     []firemon.AddressEntry
	members     []string
	invalid     []string
	predefined  bool
}

func (d *addressDraft) isGroup() bool { return len(d.members) > 0 }

func (d *addressDraft) address() firemon.Address {
	return firemon.Address{Name: d.name, Description: d.description, Entries: slices.Clone(d.entries), Predefined: d.predefined, Invalid: slices.Clone(d.invalid)}
}

func (d *addressDraft) group() firemon.AddressGroup {
	return firemon.AddressGroup{
		Name: d.name, Description: d.description, Members: slices.Clone(d.members),
		Entries: slices.Clone(d.entries), Predefined: d.predefined, Invalid: slices.Clone(d.invalid),
	}
}

// address parses: address "NAME" [ipv6] [predefined]
//
//	ip A/LEN | ip A MASK | range A B | host "FQDN" [vrouter "VR"]
//	exclude ip ... | exclude range ... | member "NAME" | description "TEXT"
func (s *state) address(b block, head *words) {
	name := head.next()
	d := s.addresses.upsert(name, func() addressDraft { return addressDraft{name: name} })
	for !head.done() {
		if head.next() == "predefined" {
			d.predefined = true
		}
	}
	for _, l := range b.body {
		w := newWords(l.Text)
		kw := w.next()
		exclude := kw == "exclude"
		if exclude {
			kw = w.next()
		}
		switch {
		case kw == "member" && !exclude:
			d.members = append(d.members, w.next())
		case kw == "description" && !exclude:
			d.description = w.next()
		case exclude || kw == "ip" || kw == "range" || kw == "host":
			e, ok := addressEntry(kw, w)
			// A malformed dotted mask may leave a valid host followed by
			// an unread token. Neither inclusion nor exclusion is exact.
			if !ok || !w.done() {
				s.diagnose(l, "invalid address")
				d.invalid = append(d.invalid, strings.TrimSpace(l.Text))
				// An unknown inclusion still contributes a member. An unknown
				// exclusion can remove even the otherwise certain addresses.
				e = firemon.AddressEntry{}
			}
			e.Exclude = exclude
			d.entries = append(d.entries, e)
		default:
			continue
		}
		s.mark(l)
	}
}

// addressEntry parses the operand after ip, range or host.
func addressEntry(kind string, w *words) (firemon.AddressEntry, bool) {
	switch kind {
	case "ip":
		addr := w.next()
		p, ok := parsePrefix(addr, w.peek())
		if _, mask := traffic.IPv4MaskBits(w.peek()); mask && !strings.Contains(addr, "/") && p.Addr().Is4() {
			w.next()
		}
		return firemon.PrefixEntry(p), ok
	case "range":
		from, err1 := netip.ParseAddr(w.next())
		to, err2 := netip.ParseAddr(w.next())
		return firemon.RangeEntry(from, to), err1 == nil && err2 == nil && from.Is4() == to.Is4() && !to.Less(from)
	case "host":
		name := w.next()
		e := firemon.FQDNEntry(name)
		if w.peek() == "vrouter" {
			w.next()
			e.VirtualRouter = w.next() // where the device resolves the name
		}
		return e, name != ""
	default:
		return firemon.AddressEntry{}, false
	}
}

// parsePrefix accepts "A/LEN" or "A" followed by a dotted mask.
func parsePrefix(text, mask string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(text); err == nil {
		return p.Masked(), true
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	if n, ok := traffic.IPv4MaskBits(mask); ok {
		if !addr.Is4() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, n).Masked(), true
	}
	if m, err := netip.ParseAddr(mask); err == nil && m.Is4() {
		return netip.Prefix{}, false // non-contiguous mask
	}
	host := firemon.HostEntry(addr)
	return host.Prefix, host.Prefix.IsValid()
}

// interfacePrefix parses an interface address: "A/LEN" or "A MASK". The
// host bits are kept.
func interfacePrefix(addr, mask string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(addr); err == nil {
		return p, true
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return netip.Prefix{}, false
	}
	bits, ok := traffic.IPv4MaskBits(mask)
	if !ok {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits), true
}
