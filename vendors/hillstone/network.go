package hillstone

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/parse"
)

// zone parses: zone "NAME" [l2|tap]
//
//	vrouter "VR" | description "TEXT" | other zone settings (ignored)
func (s *state) zone(b block, head *words) {
	name := head.next()
	mode := firemon.ZoneModeLayer3
	switch head.next() {
	case "l2":
		mode = firemon.ZoneModeLayer2
	case "tap":
		mode = firemon.ZoneModeTap
	}
	s.networkSource(b, firemon.SourceZone, name)
	z := s.zones.upsert(name, func() firemon.Zone {
		vr := DefaultVirtualRouter
		if mode != firemon.ZoneModeLayer3 {
			vr = ""
		}
		return firemon.Zone{Name: name, Mode: mode, VirtualRouter: vr}
	})
	for _, l := range b.body {
		w := newWords(l.Text)
		switch w.next() {
		case "vrouter":
			z.VirtualRouter = w.next()
		case "description":
			z.Description = w.next()
		case "bind":
			s.bindPolicy(w, name, "")
		}
		s.mark(l) // anti-attack and identification settings do not affect matching
	}
}

// iface parses: interface NAME [local]
//
//	zone "ZONE" | ip address A MASK [secondary] | ipv6 address A/LEN
//	description "TEXT" | management and tunnel settings (ignored)
func (s *state) iface(b block, head *words) {
	name := head.next()
	// MGT0, MGT1: the dedicated management ports, whatever zone they are in.
	s.networkSource(b, firemon.SourceInterface, name)
	i := s.ifaces.upsert(name, func() firemon.Interface { return firemon.Interface{Name: name, Management: isManagementPort(name)} })
	for _, l := range b.body {
		w := newWords(l.Text)
		switch kw := w.next(); kw {
		case "zone":
			i.Zone = w.next()
		case "description":
			i.Description = w.next()
		case "bind":
			s.bindPolicy(w, "", name)
		case "ip", "ipv6":
			if w.peek() != "address" {
				break
			}
			w.next()
			p, ok := interfacePrefix(w.next(), w.peek())
			if !ok || p.Addr().Is6() != (kw == "ipv6") {
				if i.Management {
					s.diagnose(l, "invalid interface address")
				} else {
					s.diagnoseImpact(l, "invalid interface address", firemon.DiagnosticForwarding)
				}
				continue
			}
			i.Addresses = append(i.Addresses, p)
		}
		s.mark(l)
	}
}

// vrouter parses: ip vrouter "VR" with its static routes and NAT rules.
func (s *state) vrouter(b block, head *words) {
	vr := head.next()
	s.routers.upsert(vr, func() firemon.VirtualRouter { return firemon.VirtualRouter{Name: vr} })
	for _, l := range b.body {
		w := newWords(l.Text)
		var ok bool
		kw := w.next()
		switch kw {
		case "ip", "ipv6":
			if w.next() != "route" {
				continue
			}
			ok = s.route(vr, kw == "ipv6", w)
			if ok {
				r := s.cfg.Routes[len(s.cfg.Routes)-1]
				s.cfg.AddSource(firemon.SourceRoute, firemon.RouteSourceName(r), l.Text)
			}
		case "snatrule", "dnatrule":
			ok = s.dynamicNAT(vr, kw, w, strings.TrimRight(l.Raw, "\r\n"))
		case "bnatrule":
			ok = s.staticNAT(vr, w, strings.TrimRight(l.Raw, "\r\n"))
		default:
			continue
		}
		if !ok {
			s.diagnoseImpact(l, "unsupported "+kw+" syntax", firemon.DiagnosticForwarding)
			continue
		}
		s.mark(l)
	}
}

// route parses: ip route PREFIX|ADDR MASK [NEXTHOP] ["INTERFACE"|INTERFACE]
// [vrouter "VR"] [distance N] [weight N] [description "TEXT"].
func (s *state) route(vr string, ipv6 bool, w *words) bool {
	dstText := w.next()
	mask := ""
	if !strings.Contains(dstText, "/") {
		if _, ok := traffic.IPv4MaskBits(w.peek()); ok {
			mask = w.next()
		}
	}
	dst, ok := parsePrefix(dstText, mask)
	if !ok || dst.Addr().Is6() != ipv6 {
		return false
	}
	r := firemon.Route{VirtualRouter: vr, Destination: dst, Distance: s.cfg.Semantics.StaticRouteDistance}
	for !w.done() {
		if !routeClause(&r, w) {
			return false
		}
	}
	if r.NextHop.IsValid() && r.NextHop.Is6() != ipv6 {
		return false
	}
	if !r.NextHop.IsValid() && r.Interface == "" && r.NextVirtualRouter == "" {
		return false
	}
	s.cfg.Routes = append(s.cfg.Routes, r)
	return true
}

func routeClause(r *firemon.Route, w *words) bool {
	t := w.toks[w.pos]
	w.next()
	switch {
	case t.quoted:
		r.Interface = t.text
	case t.text == "description":
		r.Description = w.next()
	case t.text == "vrouter":
		r.NextVirtualRouter = w.next()
	case t.text == "distance" || t.text == "weight":
		n, err := strconv.ParseUint(w.next(), 10, 32)
		if err != nil {
			return false
		}
		if t.text == "distance" {
			r.Distance = uint32(n)
		} else {
			r.Metric = uint32(n)
		}
	default:
		if hop, err := netip.ParseAddr(t.text); err == nil {
			r.NextHop = hop
			return true
		}
		if !looksLikeInterface(t.text) {
			return false
		}
		r.Interface = t.text
	}
	return true
}

// looksLikeInterface accepts StoneOS interface names such as ethernet0/1,
// xethernet0/24.401, tunnel3, aggregate1 and null0.
func looksLikeInterface(name string) bool {
	if name == "" || strings.ContainsAny(name, " \"") {
		return false
	}
	last := name[len(name)-1]
	return last >= '0' && last <= '9'
}

// dynamicNAT parses:
//
//	snatrule id N [from OPERAND] [to OPERAND] [service "S"] [eif IF]
//	  trans-to (ip A | address-book "X" | eif-ip) mode static|dynamicip|dynamicport
//	  [sticky] [log] [disable]
//	dnatrule id N [from OPERAND] [to OPERAND] [service "S"]
//	  trans-to (ip A | address-book "X") [port N] [load-balance] [log] [disable]
//
// OPERAND is address-book "X", ip PREFIX or range A B.
func (s *state) dynamicNAT(vr, kw string, w *words, line string) bool {
	n := firemon.NATRuleSpec{VirtualRouter: vr}
	var t firemon.Translation
	var place string
	for !w.done() {
		if takeNATPlacement(w, &place) {
			continue
		}
		if !s.natClause(&n, &t, w) {
			return false
		}
	}
	if n.ID == "" || t.Mode == firemon.TranslationModeUnset {
		return false
	}
	if kw == "dnatrule" {
		n.TranslatedDestination = t
	} else {
		n.TranslatedSource = t
	}
	at, ok := placementIndex(s.cfg.NATRules, place, func(o firemon.NATRuleSpec) (string, bool) {
		return o.ID, s.cfg.Semantics.SameNATTable(n, o)
	})
	if !ok {
		s.natOrderErr = fmt.Errorf("hillstone: %s %s in virtual router %q: invalid placement %q", kw, n.ID, vr, place)
		return false
	}
	s.cfg.NATRules = slices.Insert(s.cfg.NATRules, at, n)
	s.cfg.AddNATSource(vr, n.TableSide(), n.ID, line)
	return true
}

func takeNATPlacement(w *words, place *string) bool {
	switch w.peek() {
	case "top":
		*place = w.next()
	case "before", "after":
		*place = w.next() + " " + w.next()
	default:
		return false
	}
	return true
}

// placementIndex resolves the anchor only within the native table of this statement.
func placementIndex[T any](rules []T, place string, localID func(T) (string, bool)) (int, bool) {
	if place == "" {
		return len(rules), true
	}
	kw, ref, _ := strings.Cut(place, " ")
	for i, rule := range rules {
		id, local := localID(rule)
		if local && (kw == "top" || id == ref) {
			if kw == "after" {
				i++
			}
			return i, true
		}
	}
	return len(rules), kw == "top"
}

func (s *state) natClause(n *firemon.NATRuleSpec, t *firemon.Translation, w *words) bool {
	switch kw := w.next(); kw {
	case "id":
		n.ID = w.next()
	case "from", "to":
		ref, ok := natOperand(w)
		switch {
		case !ok:
			return false
		case ref.Name == anyName:
			// The predefined Any object: an empty list matches any.
		case kw == "from":
			n.Source = append(n.Source, ref)
		default:
			n.Destination = append(n.Destination, ref)
		}
	case "service":
		if svc := w.next(); svc != anyName {
			n.Services = append(n.Services, svc)
		}
	case "eif":
		n.Egress = w.next()
	case "trans-to":
		return translation(n, t, w)
	case "port":
		p, ok := portNumber(w.next())
		t.Port = p
		return ok
	case "mode":
		mode := w.next()
		t.PortTranslation = mode == "dynamicport"
		t.StaticIP = mode == "static"
	case "disable":
		n.Disabled = true
	case "description":
		n.Description = w.next()
	case "sticky", "log", "load-balance":
	case "track-ping", "track-tcp":
		w.next() // the tracked object
	case "ingress-interface", "evr":
		// Narrow the match in ways the model does not evaluate.
		n.Conditions = append(n.Conditions, other(kw+" "+w.next()))
	default:
		n.Conditions = append(n.Conditions, other("unrecognized "+kw+" "+w.rest()))
		for !w.done() {
			w.next()
		}
	}
	return true
}

func translation(n *firemon.NATRuleSpec, t *firemon.Translation, w *words) bool {
	if w.peek() == "eif-ip" {
		w.next()
		t.Mode, t.Interface, t.Addresses = firemon.TranslationModeInterface, n.Egress, nil
		return true
	}
	ref, ok := natOperand(w)
	if !ok {
		return false
	}
	t.Mode, t.Interface, t.Addresses = firemon.TranslationModeAddress, "", []firemon.AddressRef{ref}
	return true
}

// staticNAT parses: bnatrule id N virtual OPERAND real OPERAND [disable].
func (s *state) staticNAT(vr string, w *words, line string) bool {
	m := firemon.StaticMappingSpec{VirtualRouter: vr}
	var place string
	for !w.done() {
		if takeNATPlacement(w, &place) {
			continue
		}
		switch w.next() {
		case "id":
			m.ID = w.next()
		case "virtual":
			ref, ok := natOperand(w)
			if !ok {
				return false
			}
			m.Mapped = ref
		case "real":
			ref, ok := natOperand(w)
			if !ok {
				return false
			}
			m.Real = ref
		case "disable":
			m.Disabled = true
		case "log":
		default:
			return false
		}
	}
	if m.ID == "" || (m.Real == firemon.AddressRef{}) || (m.Mapped == firemon.AddressRef{}) {
		return false
	}
	at, ok := placementIndex(s.cfg.StaticMappings, place, func(other firemon.StaticMappingSpec) (string, bool) {
		return other.ID, m.VirtualRouter == other.VirtualRouter
	})
	if !ok {
		s.natOrderErr = fmt.Errorf("hillstone: bnatrule %s in virtual router %q: invalid placement %q", m.ID, vr, place)
		return false
	}
	s.cfg.StaticMappings = slices.Insert(s.cfg.StaticMappings, at, m)
	s.cfg.AddNATSource(vr, firemon.NATKindUnset, m.ID, line)
	return true
}

// natOperand parses address-book "X", ip PREFIX or range A B.
func natOperand(w *words) (firemon.AddressRef, bool) {
	switch kind := w.next(); kind {
	case "address-book", "addr-book":
		return firemon.NamedAddress(w.next()), true
	case "ip", "range":
		e, ok := addressEntry(kind, w)
		return firemon.InlineAddress(e), ok
	default:
		return firemon.AddressRef{}, false
	}
}

// isManagementPort reports a StoneOS out-of-band management port: MGT
// followed by its number.
func isManagementPort(name string) bool {
	rest, ok := strings.CutPrefix(name, "MGT")
	return ok && rest != "" && strings.Trim(rest, "0123456789") == ""
}

// networkSource keeps the native object heading and attributes that describe
// its forwarding or zone membership. Other interface subcommands may carry
// tunnel or authentication material and do not belong in object lookup.
func (s *state) networkSource(b block, kind, name string) {
	lines := make([]parse.Line, 0, len(b.body))
	for _, l := range b.body {
		w := newWords(l.Text)
		first := w.next()
		switch kind {
		case firemon.SourceZone:
			if first == "vrouter" || first == "description" {
				lines = append(lines, l)
			}
		case firemon.SourceInterface:
			if first == "description" || first == "zone" || (first == "ip" || first == "ipv6") && w.next() == "address" {
				lines = append(lines, l)
			}
		}
	}
	b.body = lines
	s.recordSource(b, kind, name)
}
