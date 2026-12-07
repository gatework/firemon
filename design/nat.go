package design

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// NATMode is the translation an intent asks for.
type NATMode uint8

// NAT modes.
const (
	NATModeUnset NATMode = iota
	// NATModeSource translates the intent's sources on the way out
	// (SNAT, PAT): to Address, or to the egress interface address.
	NATModeSource
	// NATModeDestination publishes the intent's destination, one server,
	// at Address and Port (DNAT, port forwarding).
	NATModeDestination
	// NATModeStatic maps Address one to one to the intent's destination,
	// in both directions.
	NATModeStatic
)

// String returns the mode name.
func (m NATMode) String() string {
	switch m {
	case NATModeUnset:
		return "unset"
	case NATModeSource:
		return "source"
	case NATModeDestination:
		return "destination"
	case NATModeStatic:
		return "static"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (m NATMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText restores the translation mode of a reviewed intent.
func (m *NATMode) UnmarshalText(b []byte) error {
	for _, mode := range []NATMode{NATModeUnset, NATModeSource, NATModeDestination, NATModeStatic} {
		if string(b) == mode.String() {
			*m = mode
			return nil
		}
	}
	return fmt.Errorf("design: unsupported NAT mode %q", b)
}

// NATIntent asks for a translation with the access. The intent's
// addresses are the real ones: the private sources of source NAT, the
// private server of destination and static NAT.
type NATIntent struct {
	Mode NATMode `json:"mode"`
	// Address is the public address: the translated source, or the
	// published destination. Zero reuses the address of an existing rule
	// on the same egress, or for source NAT the egress interface address.
	Address netip.Addr `json:"address,omitzero"`
	// Port is the published port of destination NAT; zero publishes the
	// intent's service unchanged.
	Port uint16 `json:"port,omitempty"`
	// Interface is the egress of source NAT; empty takes it from routing.
	Interface string `json:"interface,omitempty"`
}

// NATStatus is the outcome of the NAT part of a plan.
type NATStatus uint8

// NAT statuses.
const (
	NATStatusUnset NATStatus = iota
	// NATStatusSatisfied: the rules that match first already translate as
	// asked; nothing is added.
	NATStatusSatisfied
	// NATStatusAdded: a new rule is placed where it matches first.
	NATStatusAdded
	// NATStatusNeedsAddress: a missing or ambiguous public address; assign
	// the intended address and plan again.
	NATStatusNeedsAddress
	// NATStatusIndeterminate: NAT rules that cannot be evaluated, or a
	// request the planner cannot translate safely.
	NATStatusIndeterminate
	// NATStatusConflict: an existing rule that matches first already
	// publishes the address and port elsewhere; OverrideNAT places the new
	// rule in front of it.
	NATStatusConflict
)

// String returns the status name.
func (s NATStatus) String() string {
	switch s {
	case NATStatusUnset:
		return "unset"
	case NATStatusSatisfied:
		return "satisfied"
	case NATStatusAdded:
		return "added"
	case NATStatusNeedsAddress:
		return "needs-address"
	case NATStatusIndeterminate:
		return "indeterminate"
	case NATStatusConflict:
		return "conflict"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s NATStatus) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes the status of an assessed translation.
func (s *NATStatus) UnmarshalText(text []byte) error {
	for status := NATStatusUnset; status <= NATStatusConflict; status++ {
		if string(text) == status.String() {
			*s = status
			return nil
		}
	}
	return fmt.Errorf("design: unknown NAT status %q", text)
}

// NATOutcome reports the NAT part of a plan.
type NATOutcome struct {
	Status NATStatus `json:"status"`
	// Existing lists the rules that already translate the intent.
	Existing []string `json:"existing,omitempty"`
	// Rule is the new rule; Before the rule it is placed in front of, so
	// that it matches first.
	Rule   string `json:"rule,omitempty"`
	Before string `json:"before,omitempty"`
	// Address is the public address used; Interface is set instead when
	// sources take the egress interface address.
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Reused reports an address taken from an existing NAT rule.
	Reused bool   `json:"reused,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// errNATUnplanned carries why the NAT part could not be designed.
var errNATUnplanned = errors.New("design: NAT")

// natPlan is the NAT part being designed.
type natPlan struct {
	intent      Intent
	req         query.Request // the traffic as it arrives, before NAT
	postRouting bool          // source NAT matches the translated traffic on separate lists
	paths       []query.Path
	public      traffic.AddressSet
	service     traffic.ServiceSet // published service of destination NAT
}

// planNAT designs the NAT part of intent on p.fw. It returns the outcome,
// the changes (with the objects they need), and the intent of the access
// part: the traffic as the firewall sees it before NAT.
func (p *Planner) planNAT(ctx context.Context, intent Intent, at time.Time) (NATOutcome, []Change, Intent) {
	n, _, out := p.observeNAT(ctx, intent, at)
	access := intent
	access.NAT = nil
	if !n.public.IsEmpty() {
		access.Dst, access.Service = n.public, n.service
	}
	if out.Status != NATStatusUnset {
		return out, nil, access
	}
	if !intent.Until.IsZero() || intent.Schedule != "" {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: "a new NAT mapping would remain active outside the access window"}, nil, access
	}
	if taken, conflict := n.taken(); conflict && !intent.OverrideNAT {
		taken.Address, taken.Reused = out.Address, out.Reused
		return taken, nil, access
	}
	addr := intent.NAT.Address
	if !n.public.IsEmpty() {
		addr, _ = n.public.Single()
	}
	out, changes := p.addNAT(ctx, n, addr, out.Reused)
	return out, changes, access
}

// observeNAT inspects the first translation and its coverage without proposing
// changes. An unset outcome means the observed mapping does not cover the intent.
func (p *Planner) observeNAT(ctx context.Context, intent Intent, at time.Time) (natPlan, *query.Result, NATOutcome) {
	n := natPlan{intent: intent, req: intent.Request(at), postRouting: p.fw.Semantics().NATOrder != firemon.NATOrderSingle}
	n.req.VirtualRouter = cmp.Or(n.req.VirtualRouter, p.fw.Semantics().DefaultVirtualRouter)
	in := intent.NAT
	if in.Mode != NATModeSource {
		svc, err := publishedService(intent.Service, in.Port)
		if err != nil {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}
		}
		n.service = svc
		if !singleHost(intent.Dst) {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: "destination and static NAT publish one server"}
		}
	}
	engine := p.engine(p.fw, intent)
	addr, reused, reason := p.publicAddress(ctx, n, engine)
	if in.Mode != NATModeSource {
		if reason != "" {
			return n, nil, NATOutcome{Status: NATStatusNeedsAddress, Reason: reason}
		}
		n = n.withPublication(addr)
		if !sameNATFamily(n.public, intent.Dst) {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
	}
	res, err := engine.QueryContext(ctx, n.req)
	if why := natCoverage(res, err); why != "" {
		return n, res, NATOutcome{Status: NATStatusIndeterminate, Reason: why}
	}
	n.paths = res.Paths
	if in.Mode == NATModeSource && addr.IsValid() && slices.ContainsFunc(n.paths, func(path query.Path) bool {
		return !sameNATFamily(path.Original.Src, host(addr))
	}) {
		return n, res, NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
	}
	out := p.currentNAT(ctx, p.fw, n, at)
	if in.Mode != NATModeSource {
		out.Address, out.Reused = addr.String(), reused
	}
	return n, res, out
}

func (p *Planner) addNAT(ctx context.Context, n natPlan, addr netip.Addr, reused bool) (NATOutcome, []Change) {
	selectors := n.req.Space()
	if n.intent.NAT.Mode == NATModeStatic {
		// Either endpoint of a bidirectional mapping can receive packets
		// from any peer, independent of the access request's source.
		selectors = traffic.Space{Src: n.intent.Dst.Union(n.public), Dst: traffic.AnyAddress()}
	}
	if p.selectorWidensIPv4(selectors) {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: "the new NAT selector would also match IPv4 traffic outside the request"}, nil
	}
	path := n.paths[0]
	for _, other := range n.paths[1:] {
		if other.From != path.From || other.To != path.To || other.Egress != path.Egress {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "the intent leaves by several egresses; plan each separately"}, nil
		}
	}
	if n.intent.NAT.Mode == NATModeSource && !addr.IsValid() {
		egress := cmp.Or(n.intent.NAT.Interface, path.Egress)
		pool := p.egressPool(egress, path.Original.Src, n.req.VirtualRouter)
		if !pool.IsEmpty() {
			addr, reused = hostOf(pool)
			if !reused {
				return NATOutcome{Status: NATStatusNeedsAddress, Reason: fmt.Sprintf("egress %s has multiple source NAT addresses %s", egress, pool)}, nil
			}
		}
	}
	cat := newCatalog(p.fw, p.naming)
	cat.threshold = p.threshold
	out, change, err := p.natRule(n, cat, addr, reused)
	if err != nil {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}, nil
	}
	changes := append(slices.Clone(cat.created), change)
	if err := p.verifyNAT(ctx, n, out.Rule, changes, n.req.At); err != nil {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}, nil
	}
	return out, changes
}

const natFamilyReason = "cross-family NAT cannot be verified"

func sameNATFamily(a, b traffic.AddressSet) bool {
	return !a.IsEmpty() && !b.IsEmpty() && (traffic.AnyIPv4().ContainsSet(a) && traffic.AnyIPv4().ContainsSet(b) ||
		traffic.AnyIPv6().ContainsSet(a) && traffic.AnyIPv6().ContainsSet(b))
}

func natPaths(ctx context.Context, engine *query.Engine, req query.Request) ([]query.Path, string) {
	res, err := engine.QueryContext(ctx, req)
	if why := natCoverage(res, err); why != "" {
		return nil, why
	}
	return res.Paths, ""
}

func natCoverage(res *query.Result, err error) string {
	if err != nil || len(res.Paths) == 0 {
		return "no path through the firewall"
	}
	if res.Incomplete || res.ZonesNeeded || !res.Unrouted.IsEmpty() {
		return "NAT paths do not cover the whole request"
	}
	return ""
}

func (n natPlan) withPublication(addr netip.Addr) natPlan {
	n.public = host(addr)
	n.req.Dst, n.req.Service = n.public, n.service
	return n
}

// current reports whether the rules that match first already translate
// every path as asked, or cannot be evaluated.
func (n natPlan) current() NATOutcome {
	var existing []string
	complete := true
	for _, path := range n.paths {
		if len(path.NATUncertain) > 0 || path.Incomplete {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "NAT rules or paths cannot be evaluated completely"}
		}
		if h := path.DestinationNAT; h != nil && !sameNATFamily(path.Original.Dst, h.Translated) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
		if slices.ContainsFunc(path.SourceNAT, func(h query.NATHit) bool { return !sameNATFamily(path.Original.Src, h.Translated) }) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
		ids, ok := n.translations(path)
		complete = complete && ok
		for _, id := range ids {
			if !slices.Contains(existing, id) {
				existing = append(existing, id)
			}
		}
	}
	if !complete || len(existing) == 0 {
		return NATOutcome{}
	}
	return NATOutcome{Status: NATStatusSatisfied, Existing: existing}
}

// translations proves coverage of each packet on this path. Separate source
// rules can jointly cover the path or leave an untranslated remainder.
func (n natPlan) translations(path query.Path) ([]string, bool) {
	if n.intent.NAT.Mode != NATModeSource {
		h := path.DestinationNAT
		if h == nil || !n.wanted(*h) {
			return nil, false
		}
		return []string{hitID(*h)}, true
	}
	if n.intent.NAT.Interface != "" && n.intent.NAT.Interface != path.Egress {
		return nil, false
	}
	space := path.Original
	if n.postRouting {
		space = path.Policy
	}
	missing := traffic.NewRegion(space)
	var ids []string
	for _, h := range path.SourceNAT {
		if !n.wanted(h) {
			return nil, false
		}
		missing = missing.SubtractRegion(h.Space)
		ids = append(ids, hitID(h))
	}
	return ids, missing.IsEmpty()
}

// taken reports a published address and port that the first matching
// rule already sends to another server: moving a new rule in front would
// silently take the traffic away from it.
func (n natPlan) taken() (NATOutcome, bool) {
	if n.intent.NAT.Mode == NATModeSource {
		return NATOutcome{}, false
	}
	for _, path := range n.paths {
		if h := path.DestinationNAT; h != nil && !n.wanted(*h) {
			return NATOutcome{
				Status: NATStatusConflict, Existing: []string{hitID(*h)},
				Reason: n.public.String() + " " + n.service.String() + " is already published to " + h.Translated.String(),
			}, true
		}
	}
	return NATOutcome{}, false
}

// PublishedService is the service clients reach for destination NAT: the
// intent's service on the published port, or unchanged when port is zero.
func PublishedService(s traffic.ServiceSet, port uint16) (traffic.ServiceSet, error) {
	return publishedService(s, port)
}

// wanted reports whether a translation is the one asked for.
func (n natPlan) wanted(h query.NATHit) bool {
	in := n.intent.NAT
	switch in.Mode {
	case NATModeSource:
		return !in.Address.IsValid() || h.Translated.Equal(host(in.Address))
	case NATModeDestination, NATModeStatic:
		if !h.Translated.Equal(n.intent.Dst) {
			return false
		}
		if in.Mode == NATModeStatic && h.Static == nil {
			return false
		}
		var port uint16
		if h.Rule != nil {
			port = h.Rule.Translation(firemon.NATKindDestination).Port
		}
		if port == 0 {
			return n.service.Equal(n.intent.Service)
		}
		want, ok := singlePort(n.intent.Service)
		return ok && port == want
	case NATModeUnset:
	}
	return false
}

func hitID(h query.NATHit) string {
	if h.Rule != nil {
		return h.Rule.Spec().ID
	}
	return "static " + h.Static.Spec().ID
}

// publicAddress uses an assigned address, an unambiguous existing publication,
// or the only address already serving this complete client and service scope.
func (p *Planner) publicAddress(ctx context.Context, n natPlan, engine *query.Engine) (addr netip.Addr, reused bool, reason string) {
	in := n.intent.NAT
	if in.Address.IsValid() || in.Mode == NATModeSource {
		return in.Address, false, ""
	}
	candidates := p.publications(n)
	switch len(candidates) {
	case 0:
		return netip.Addr{}, false, "no public address given or in use for " + n.intent.Dst.String()
	case 1:
		return candidates[0], true, ""
	}

	if matched := p.currentPublication(ctx, n, engine, candidates); matched.IsValid() {
		return matched, true, ""
	}
	return netip.Addr{}, false, fmt.Sprintf("server %s has multiple public addresses %v", n.intent.Dst, candidates)
}

func (p *Planner) currentPublication(ctx context.Context, n natPlan, engine *query.Engine, candidates []netip.Addr) netip.Addr {
	var matched netip.Addr
	for _, candidate := range candidates {
		trial := n.withPublication(candidate)
		var reason string
		trial.paths, reason = natPaths(ctx, engine, trial.req)
		if reason != "" {
			return netip.Addr{} // an unobserved path cannot disambiguate the endpoint
		}
		out := p.currentNAT(ctx, p.fw, trial, n.req.At)
		if out.Status == NATStatusIndeterminate {
			return netip.Addr{}
		}
		if out.Status != NATStatusSatisfied {
			continue
		}
		if matched.IsValid() {
			return netip.Addr{}
		}
		matched = candidate
	}
	return matched
}

func (p *Planner) publications(n natPlan) []netip.Addr {
	found := make(map[netip.Addr]struct{})
	for _, r := range p.fw.NATRulesFor(firemon.NATKindDestination) {
		if r.Spec().Disabled || !r.Decidable() || !r.InVirtualRouter(n.req.VirtualRouter) || !r.Translated(firemon.NATKindDestination).Equal(n.intent.Dst) {
			continue
		}
		if a, ok := hostOf(r.Match().Dst); ok && sameNATFamily(r.Match().Dst, n.intent.Dst) {
			found[a] = struct{}{}
		}
	}
	for _, m := range p.fw.StaticMappings() {
		if m.Enabled() && m.InVirtualRouter(n.req.VirtualRouter) && m.Real().Equal(n.intent.Dst) {
			if a, ok := hostOf(m.Mapped()); ok && sameNATFamily(m.Mapped(), n.intent.Dst) {
				found[a] = struct{}{}
			}
		}
	}
	return slices.SortedFunc(maps.Keys(found), netip.Addr.Compare)
}

// natRule builds the rule (or mapping) and its placement.
func (p *Planner) natRule(n natPlan, cat *catalog, addr netip.Addr, reused bool) (NATOutcome, Change, error) {
	single := p.fw.Semantics().NATOrder == firemon.NATOrderSingle
	vr := cmp.Or(n.intent.VirtualRouter, p.fw.Semantics().DefaultVirtualRouter)
	var (
		r     firemon.NATRuleSpec
		match traffic.Space
		out   NATOutcome
		err   error
	)
	switch n.intent.NAT.Mode {
	case NATModeSource:
		r, match, out, err = p.sourceRule(n, cat, addr, reused, single)
	case NATModeDestination:
		r, match, out = p.destinationRule(n, cat, addr, reused, single, vr)
	case NATModeStatic:
		if single {
			return p.staticPAN(n, cat, addr, reused)
		}
		m := firemon.StaticMappingSpec{ID: p.nextStaticID(vr), VirtualRouter: vr, Real: inlineHost(mustHost(n.intent.Dst)), Mapped: inlineHost(addr)}
		return NATOutcome{Status: NATStatusAdded, Rule: m.ID, Address: addr.String(), Reused: reused}, AddStaticNAT{Mapping: m}, nil
	case NATModeUnset:
		err = fmt.Errorf("%w: no mode", errNATUnplanned)
	}
	if err != nil {
		return NATOutcome{}, nil, err
	}
	if !single {
		r.VirtualRouter = vr
	}
	r.Name = n.intent.Name
	r.ID = p.nextNATID(r, cat, single)
	r.Name = ""
	if single {
		r.Name = r.ID
	}
	out.Status, out.Rule = NATStatusAdded, r.ID
	out.Before = p.natPlacement(r, match, single)
	return out, AddNAT{Rule: r, Before: out.Before}, nil
}

// sourceRule builds a source NAT rule matching exactly the intent, on its
// egress, to addr or to the egress interface address.
func (p *Planner) sourceRule(n natPlan, cat *catalog, addr netip.Addr, reused, single bool) (firemon.NATRuleSpec, traffic.Space, NATOutcome, error) {
	path := n.paths[0]
	egress := cmp.Or(n.intent.NAT.Interface, path.Egress)
	if egress == "" {
		return firemon.NATRuleSpec{}, traffic.Space{}, NATOutcome{}, fmt.Errorf("%w: the egress interface is unknown; set it", errNATUnplanned)
	}
	name := "NAT_" + n.intent.Name
	r := firemon.NATRuleSpec{
		Source:      refs(cat.oneAddress(cat.addressNames(n.intent.Src), n.intent.Src, name+"_src")),
		Destination: refs(cat.oneAddress(cat.addressNames(n.intent.Dst), n.intent.Dst, name+"_dst")),
		Services:    cat.oneService(cat.serviceNames(n.intent.Service), n.intent.Service, name+"_svc"),
		Egress:      egress,
	}
	out := NATOutcome{Interface: egress}
	r.TranslatedSource = firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: egress, PortTranslation: true}
	if addr.IsValid() {
		r.TranslatedSource = firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(addr)}, PortTranslation: true}
		out = NATOutcome{Address: addr.String(), Reused: reused}
	}
	if single {
		r.From, r.To, r.Egress = []string{path.From}, []string{path.To}, ""
	}
	return r, traffic.Space{Src: n.intent.Src, Dst: n.intent.Dst, Service: n.intent.Service}, out, nil
}

// destinationRule builds a destination NAT rule publishing the server at
// addr on the published service.
func (p *Planner) destinationRule(n natPlan, cat *catalog, addr netip.Addr, reused, single bool, vr string) (firemon.NATRuleSpec, traffic.Space, NATOutcome) {
	r := firemon.NATRuleSpec{
		Source:                refs(cat.oneAddress(cat.addressNames(n.intent.Src), n.intent.Src, "NAT_"+n.intent.Name+"_src")),
		Destination:           []firemon.AddressRef{inlineHost(addr)},
		Services:              cat.oneService(cat.serviceNames(n.service), n.service, "NAT_"+n.intent.Name+"_svc"),
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(mustHost(n.intent.Dst))}, StaticIP: !n.postRouting},
	}
	if n.intent.NAT.Port != 0 {
		r.TranslatedDestination.Port, _ = singlePort(n.intent.Service)
	}
	if single {
		// PAN-OS matches the original packet: the zone the public address
		// routes to, before translation.
		r.From, r.To = []string{n.paths[0].From}, []string{p.zoneOf(n.public, vr)}
	}
	match := traffic.Space{Src: n.intent.Src, Dst: n.public, Service: n.service}
	return r, match, NATOutcome{Address: addr.String(), Reused: reused}
}

// staticPAN builds a PAN-OS bi-directional static-ip rule: the server's
// outbound translation, whose reverse half publishes it.
func (p *Planner) staticPAN(n natPlan, cat *catalog, addr netip.Addr, reused bool) (NATOutcome, Change, error) {
	server := mustHost(n.intent.Dst)
	outside := n.paths[0].From
	r := firemon.NATRuleSpec{
		From: []string{p.zoneOf(n.intent.Dst, n.req.VirtualRouter)}, To: []string{outside},
		Source:           []firemon.AddressRef{inlineHost(server)},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(addr)}, StaticIP: true},
	}
	r.Name = n.intent.Name
	r.ID = p.nextNATID(r, cat, true)
	r.Name = r.ID
	match := traffic.Space{Src: n.intent.Dst, Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
	before := p.natPlacement(r, match, true)
	out := NATOutcome{Status: NATStatusAdded, Rule: r.ID, Before: before, Address: addr.String(), Reused: reused}
	return out, AddNAT{Rule: r, Before: before, Bidirectional: true}, nil
}

// natPlacement returns the first rule of the new rule's NAT list that may
// match some of its traffic: the new rule goes in front of it so that it
// matches first. Empty means the end of the list.
func (p *Planner) natPlacement(r firemon.NATRuleSpec, match traffic.Space, single bool) string {
	for _, e := range p.fw.NATRules() {
		spec := e.Spec()
		if spec.Disabled || !p.fw.Semantics().SameNATTable(spec, r) {
			continue // disabled rules match nothing
		}
		if spec.Egress != "" && r.Egress != "" && spec.Egress != r.Egress {
			continue
		}
		if single && !zonesMeet(spec.From, r.From) {
			continue
		}
		if e.Bound().Overlaps(match) {
			return spec.ID
		}
	}
	return ""
}

func zonesMeet(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	return slices.ContainsFunc(a, func(z string) bool { return slices.Contains(b, z) })
}

// nextNATID returns a free identifier: the next number of the rule's NAT
// list on vendors with numeric IDs, a unique name otherwise.
func (p *Planner) nextNATID(r firemon.NATRuleSpec, cat *catalog, single bool) string {
	if !p.fw.Semantics().NumericRuleIDs || single {
		var base string
		switch {
		case r.TranslatedDestination.Mode == firemon.TranslationModeAddress && len(r.TranslatedDestination.Addresses) == 1:
			base = "DNAT_" + r.TranslatedDestination.Addresses[0].Entry.Prefix.Addr().String()
			if r.TranslatedDestination.Port != 0 {
				base += "-" + strconv.Itoa(int(r.TranslatedDestination.Port))
			}
		case len(r.To) == 1:
			base = "To_" + r.To[0]
		default:
			base = "SNAT"
		}
		if r.Name != "" {
			base += "_" + r.Name
		}
		return cat.unique(base)
	}
	highest := 0
	for _, e := range p.fw.NATRules() {
		if !p.fw.Semantics().SameNATTable(e.Spec(), r) {
			continue
		}
		if v, err := strconv.Atoi(e.Spec().ID); err == nil {
			highest = max(highest, v)
		}
	}
	return strconv.Itoa(highest + 1)
}

func (p *Planner) nextStaticID(vr string) string {
	highest := 0
	for _, m := range p.fw.StaticMappings() {
		if p.fw.Semantics().NATTableRouter(m.Spec().VirtualRouter) != vr {
			continue
		}
		if v, err := strconv.Atoi(m.Spec().ID); err == nil {
			highest = max(highest, v)
		}
	}
	return strconv.Itoa(highest + 1)
}

// egressPool finds the configured source address pools of this uplink. For
// an unassigned request only a unique address can be reused across policies.
func (p *Planner) egressPool(egress string, src traffic.AddressSet, vr string) traffic.AddressSet {
	if egress == "" {
		return traffic.AddressSet{}
	}
	family := traffic.AnyIPv4()
	if traffic.AnyIPv6().ContainsSet(src) {
		family = traffic.AnyIPv6()
	}
	var pool traffic.AddressSet
	for _, r := range p.fw.NATRulesFor(firemon.NATKindSource) {
		spec := r.Spec()
		if spec.Disabled || !r.Decidable() || !r.InVirtualRouter(vr) || spec.Egress != egress || spec.TranslatedSource.Mode != firemon.TranslationModeAddress {
			continue
		}
		pool = pool.Union(r.Translated(firemon.NATKindSource).Intersect(family))
	}
	return pool
}

// zoneOf returns the zone routing sends addresses to; empty when unknown.
func (p *Planner) zoneOf(s traffic.AddressSet, vr string) string {
	t, ok := p.fw.RoutingTable(cmp.Or(vr, p.fw.Semantics().DefaultVirtualRouter))
	if !ok {
		return ""
	}
	egress, _ := t.Lookup(s)
	for _, e := range egress {
		if e.Zone != "" {
			return e.Zone
		}
	}
	return ""
}

// verifyNAT applies the NAT changes and checks that every path of the
// intent is now translated as asked by the new rule.
func (p *Planner) verifyNAT(ctx context.Context, n natPlan, id string, changes []Change, at time.Time) error {
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return err
	}
	after, err := firemon.Compile(cfg)
	if err != nil {
		return err
	}
	res, err := p.engine(after, n.intent).QueryContext(ctx, n.req)
	if err != nil {
		return err
	}
	if res.Incomplete || res.ZonesNeeded || !res.Unrouted.IsEmpty() {
		return fmt.Errorf("%w: incomplete NAT paths", errNATUnplanned)
	}
	n.paths = res.Paths
	if p.currentNAT(ctx, after, n, at).Status != NATStatusSatisfied {
		return fmt.Errorf("%w: the effective translations do not cover the request", errNATUnplanned)
	}
	return n.verifyMappingScope(ctx, p.fw, after, id, at)
}

// currentNAT proves both halves of a static publication. An earlier source
// rule can override it even when inbound packets reach the correct server.
func (p *Planner) currentNAT(ctx context.Context, fw *firemon.Firewall, n natPlan, at time.Time) NATOutcome {
	out := n.current()
	if out.Status != NATStatusSatisfied || n.intent.NAT.Mode != NATModeStatic {
		return out
	}
	addr, _ := n.public.Single() // withPublication pins one public IP
	reverse := natPlan{intent: Intent{NAT: &NATIntent{Mode: NATModeSource, Address: addr}}, postRouting: n.postRouting}
	engine := p.engine(fw, n.intent)
	for _, forward := range n.paths {
		reverse.paths = staticReturnPaths(ctx, fw, engine, forward, at)
		if len(reverse.paths) == 0 {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "incomplete NAT exposure proof"}
		}
		result := reverse.current()
		if result.Status == NATStatusSatisfied {
			continue
		}
		if result.Status == NATStatusIndeterminate {
			return result
		}
		if len(forward.Conditions) != 0 || slices.ContainsFunc(reverse.paths, func(path query.Path) bool { return len(path.Conditions) != 0 }) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "NAT rules or paths cannot be evaluated completely"}
		}
		return NATOutcome{Status: NATStatusConflict, Reason: "the outbound translation of the static mapping differs"}
	}
	return out
}

// staticReturnPaths starts the server's outbound connection where the forward
// packet left. Routed exits must be discovered independently. For bridged
// forwarding, the known pair of zones supplies the missing direction.
func staticReturnPaths(ctx context.Context, fw *firemon.Firewall, engine *query.Engine, forward query.Path, at time.Time) []query.Path {
	if forward.Ingress == "" || forward.Egress == "" || forward.VirtualRouter == "" || forward.EgressVirtualRouter == "" {
		return nil
	}
	req := query.Request{
		Src: forward.Translated.Dst, Dst: forward.Original.Src, Service: traffic.AnyService(),
		FromZone: forward.To, VirtualRouter: forward.EgressVirtualRouter, IngressInterface: forward.Egress, At: at,
	}
	clientZone, clientOK := fw.Zone(forward.From)
	serverZone, serverOK := fw.Zone(forward.To)
	if !clientOK || !serverOK {
		return nil
	}
	if clientZone.Mode == firemon.ZoneModeLayer2 || serverZone.Mode == firemon.ZoneModeLayer2 {
		req.ToZone = forward.From
	}
	res, err := engine.QueryContext(ctx, req)
	if err != nil || res.Incomplete || res.Unplaced || !res.Unrouted.IsEmpty() {
		return nil
	}
	for _, path := range res.Paths {
		if path.To == "" || path.EgressVirtualRouter == "" || path.Egress == "" {
			return nil
		}
	}
	return res.Paths
}

// publishedService is the service clients reach: the intent's service on
// the published port.
func publishedService(s traffic.ServiceSet, port uint16) (traffic.ServiceSet, error) {
	if port == 0 {
		return s, nil
	}
	if _, ok := singlePort(s); !ok {
		return traffic.ServiceSet{}, fmt.Errorf("%w: port translation needs one TCP or UDP port, not %s", errNATUnplanned, s)
	}
	for r := range s.All() {
		return traffic.NewService(r.ProtocolLow, r.Src, traffic.Port(port)), nil
	}
	return traffic.ServiceSet{}, nil
}

// singlePort returns the one destination port of a single-protocol
// service.
func singlePort(s traffic.ServiceSet) (uint16, bool) {
	var port uint16
	n := 0
	for r := range s.All() {
		n++
		if r.ProtocolLow != r.ProtocolHigh || !r.ProtocolLow.HasPorts() || r.Dst.Low != r.Dst.High {
			return 0, false
		}
		port = r.Dst.Low
	}
	return port, n == 1
}

func host(a netip.Addr) traffic.AddressSet {
	return traffic.NewAddressSet(netip.PrefixFrom(a, a.BitLen()))
}

func hostOf(s traffic.AddressSet) (netip.Addr, bool) {
	rs := s.Ranges()
	if len(rs) != 1 || rs[0].From() != rs[0].To() {
		return netip.Addr{}, false
	}
	return rs[0].From(), true
}

func singleHost(s traffic.AddressSet) bool {
	_, ok := hostOf(s)
	return ok
}

func mustHost(s traffic.AddressSet) netip.Addr {
	a, _ := hostOf(s)
	return a
}

func inlineHost(a netip.Addr) firemon.AddressRef { return firemon.InlineAddress(firemon.HostEntry(a)) }

func refs(names []string) []firemon.AddressRef {
	out := make([]firemon.AddressRef, len(names))
	for i, n := range names {
		out[i] = firemon.NamedAddress(n)
	}
	return out
}
