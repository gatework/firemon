package query

import (
	"context"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// discoverTargets expands a request into its targets, the plain
// destination addresses and each destination domain, times each
// application, and discovers the paths of every target.
func (e *search) discoverTargets(ctx context.Context, res *Result, table *firemon.RoutingTable) {
	req := res.Request
	answers := req.clientAnswers()
	missing := make(map[string]bool)
	for _, t := range e.appTargets(req) {
		if res.Incomplete || ctx.Err() != nil {
			return
		}
		if t.incomplete {
			res.UnresolvedApplications = append(res.UnresolvedApplications, t.app)
			continue
		}
		e.application, e.member, e.users = t.app, t.member(), req.Users
		if t.inferred {
			e.member = ""
		}
		base := req
		base.Service = t.service
		if !base.Dst.IsEmpty() {
			e.domain, e.resolved = "", false
			ps, lost, inc := e.discover(ctx, base, table)
			res.Paths = append(res.Paths, t.tag(ps, "", false)...)
			res.Unrouted, res.Incomplete = res.Unrouted.Union(lost), inc || e.incomplete
		}
		for _, d := range req.DstDomains {
			if res.Incomplete || ctx.Err() != nil {
				return
			}
			answer := answers[traffic.NormalizeDomain(d)]
			ps, lost, inc := e.discoverDomain(ctx, base, table, d, answer)
			res.Paths = append(res.Paths, t.tag(ps, d, e.resolved)...)
			res.Unrouted, res.Incomplete = res.Unrouted.Union(lost), inc || e.incomplete
			if !res.Incomplete && len(ps) == 0 && lost.IsEmpty() && !missing[d] {
				missing[d] = true
				res.UnlocatedDomains = append(res.UnlocatedDomains, d)
			}
		}
	}
}

// appTarget is the application a part of the request is evaluated as.
type appTarget struct {
	incomplete   bool // explicit group with no reliable enumeration
	service      traffic.ServiceSet
	app          string             // named or inferred application; empty when several or none
	family       []string           // applications matched against rules
	guesses      []firemon.AppGuess // preserve service-to-family evidence when evaluation paths coalesce
	inferred     bool
	unidentified bool
}

func (t appTarget) member() string {
	if !t.inferred && len(t.family) == 1 {
		return t.family[0]
	}
	return t.app
}

func (t appTarget) tag(paths []Path, domain string, resolved bool) []Path {
	for i := range paths {
		p := &paths[i]
		p.Domain, p.DomainResolved, p.Application = domain, resolved, t.app
		p.guesses = t.guesses
		p.AppFamily, p.AppInferred, p.AppUnidentified = slices.Clone(t.family), t.inferred, t.unidentified
	}
	return paths
}

// appTargets splits a request by application. Named applications are
// targets of their own. Otherwise, unless the request is strict, the
// service is split by the standard application of its ports; parts that
// every application rule of the firewall treats alike are evaluated
// together, so a wide service costs one path per distinct treatment.
func (e *Engine) appTargets(req Request) []appTarget {
	if len(req.Applications) > 0 {
		return e.namedTargets(req)
	}
	if req.Strict || (len(e.appRules) == 0 && !e.urlRules) {
		return []appTarget{{service: req.Service}}
	}
	var out []appTarget
	var keys []string
	for _, g := range e.fw.IdentifyApplications(req.Service) {
		key := e.appSignature(g.Apps)
		if g.Unidentified() {
			key += "?" // unknown applications may match only here
		} else if e.urlRules && !e.webApps(g.Apps) {
			key += "-" // URL categories cannot match
		}
		i := slices.Index(keys, key)
		if i < 0 {
			keys = append(keys, key)
			out = append(out, appTarget{inferred: true})
			i = len(out) - 1
		}
		t := &out[i]
		t.service = t.service.Union(g.Service)
		t.guesses = append(t.guesses, g)
		t.family = append(t.family, g.Apps...)
		t.unidentified = t.unidentified || g.Unidentified()
		if t.app == "" && len(g.Apps) > 0 && !t.unidentified && len(t.family) == len(g.Apps) {
			t.app = g.Apps[0]
		} else if len(t.family) != len(g.Apps) || t.unidentified {
			t.app = ""
		}
	}
	return out
}

// namedTargets expands a requested group by member. Even when two members
// share a port, their identities remain distinct throughout evaluation.
func (e *Engine) namedTargets(req Request) []appTarget {
	var out []appTarget
	for _, app := range req.Applications {
		members, group := e.fw.ApplicationGroupMembers(app)
		if !group {
			out = append(out, appTarget{service: e.applicationService(req.Service, app), app: app})
			continue
		}
		if _, ok := e.fw.ApplicationPorts(app); !ok {
			out = append(out, appTarget{app: app, incomplete: true})
			continue
		}
		for _, m := range members {
			if _, nested := e.fw.ApplicationGroupMembers(m); nested {
				continue
			}
			service := e.applicationService(req.Service, m)
			if service.IsAny() {
				// A predefined group may know aggregate ports without
				// defining the standard service of each individual member.
				out = append(out, appTarget{app: app, incomplete: true})
				break
			}
			out = append(out, appTarget{service: service, app: app, family: []string{m}})
		}
	}
	return out
}

// appSignature names the application rules that admit one of apps: parts
// of a request with the same signature are decided alike.
func (e *Engine) appSignature(apps []string) string {
	b := make([]byte, (len(e.appRules)+7)/8)
	for i, r := range e.appRules {
		if r.MatchesAnyApplication(apps) {
			b[i/8] |= 1 << (i % 8)
		}
	}
	return string(b)
}

// applicationService is the service evaluated for an application target:
// the requested service, or the application's default ports when the
// request leaves the service open.
func (e *Engine) applicationService(s traffic.ServiceSet, app string) traffic.ServiceSet {
	if app == "" || !s.IsAny() {
		return s
	}
	if ports, ok := e.fw.ApplicationPorts(app); ok && !ports.IsEmpty() {
		return ports
	}
	return s
}

// discoverDomain routes a domain target by its resolved addresses, or
// through the default route when they are unknown.
func (e *search) discoverDomain(ctx context.Context, req Request, table *firemon.RoutingTable, domain string, answer clientAnswer) ([]Path, traffic.AddressSet, bool) {
	if answer.missing(domain, req.RequireResolvedDomains) {
		return nil, traffic.AddressSet{}, false
	}
	dst := answer.addresses
	e.domain, e.resolved = domain, !dst.IsEmpty()
	if !req.domainRoute.IsEmpty() {
		dst = req.domainRoute
	}
	if dst.IsEmpty() {
		// Discovery restricts unknown answers to the default route of each
		// ingress before applying the ordinary NAT and forwarding stages.
		dst = traffic.AnyAddress()
	}
	req.Dst = dst
	return e.discover(ctx, req, table)
}

// defaultDestinations excludes addresses covered by more specific routes.
// Forwarding subsequently resolves all default exits, including next-VR.
func defaultDestinations(table *firemon.RoutingTable, family traffic.AddressSet) traffic.AddressSet {
	if table == nil {
		return traffic.AddressSet{}
	}
	egress, _ := table.Lookup(family)
	for _, g := range egress {
		if g.Route.Destination.Bits() == 0 && !g.Route.Discard {
			return g.Addresses // every equal-cost default covers this same set
		}
	}
	return traffic.AddressSet{}
}

// view is how one rule matches one path's target.
type view struct {
	match, bound traffic.Space
	// certain is matched for sure when the rule is not decidable; empty
	// when nothing is.
	certain   traffic.Space
	decidable bool
	skip      bool // the rule certainly does not match this target
	// assumed: the rule is skipped because a criterion the request did not
	// give is taken not to hold (a premise of the result).
	assumed bool
	// domainPremise: the rule is undecidable only by domain names it may
	// resolve to; its certain part decides, and the rest is taken not to
	// match an address target (a premise).
	domainPremise bool
	// No domain premise settles an unresolved identity or URL category.
	conditionUncertain bool
	// appExcluded marks a rule skipped because of application identity,
	// including URL category rules on identified non-web traffic.
	appExcluded    bool
	domainExcluded bool // target IP outside the destination selector
}

// ruleView adapts a rule to the target of path p: an application target
// skips rules for other applications and uses application default ports
// for application-default services; a domain target matches the rule's
// domain patterns by name and its addresses through the resolution.
func (e *Engine) ruleView(r *firemon.SecurityRule, p *Path) view {
	apps := p.matchApps()
	named := len(apps) > 0 || p.AppUnidentified
	v := view{match: r.Match(), bound: r.Bound(), decidable: r.DecidableFor(p.Domain != "", named)}
	v.certain, _ = r.Certain()
	var covered, possible traffic.AddressSet
	if p.Domain != "" {
		covered, possible = r.DomainBounds(p.Domain)
		// Screen the destination before user and application premises.
		// Literal IPs and unresolved object members remain candidates.
		v.bound.Dst = v.match.Dst.Union(possible)
		if !v.bound.Dst.Overlaps(p.Policy.Dst) {
			return view{skip: true, domainExcluded: true, bound: v.bound}
		}
		if !p.DomainResolved {
			// A premise applies to the name as a whole until DNS fixes its IP.
			v.bound.Dst = p.Policy.Dst
		}
	}
	unknownApp := false
	if named {
		if !r.MatchesAnyApplication(apps) {
			if !e.possibleApplication(r, p) {
				return view{skip: true, appExcluded: true, bound: v.bound}
			}
			// An application the book does not know may use any port the
			// book leaves unclaimed.
			v.decidable, v.certain, unknownApp = false, traffic.Space{}, true
		}
	} else if ports, ok := e.appPorts[r]; ok {
		v = appPortsView(v, r, ports, p)
		if v.skip {
			return v
		}
	}
	if v = e.conditionView(r, p, v, named && !unknownApp); v.skip {
		return v
	}
	if unknownApp {
		v.decidable, v.certain = false, traffic.Space{}
	} else if named && r.DefaultPorts() {
		ports, exact := e.fw.RuleServices(r, apps)
		v.match.Service = ports
		if exact {
			v.bound.Service = ports
		} else {
			if v.decidable {
				v.certain = v.match // an explicit service may still decide
			}
			v.decidable, unknownApp = false, true
		}
	}
	if !unknownApp {
		v = addressView(v, r, named, p.Domain == "" && !p.strict)
	}
	if p.Domain == "" {
		return v
	}
	return domainView(v, covered, possible, p.DomainResolved, p.Policy.Dst)
}

func (e *Engine) possibleApplication(r *firemon.SecurityRule, p *Path) bool {
	return r.ApplicationsIncomplete() || p.AppUnidentified && e.unknownApps[r]
}

// ApplicationGuesses returns the standard-port assumptions for this
// path's incoming service. One evaluation can represent several different
// families when the policy treats them identically.
func (p *Path) ApplicationGuesses() []firemon.AppGuess {
	if !p.AppInferred {
		return nil
	}
	if len(p.guesses) == 0 {
		return []firemon.AppGuess{{Service: p.Original.Service, Apps: slices.Clone(p.AppFamily)}}
	}
	var out []firemon.AppGuess
	for _, g := range p.guesses {
		if s := g.Service.Intersect(p.Original.Service); !s.IsEmpty() {
			out = append(out, firemon.AppGuess{Service: s, Apps: slices.Clone(g.Apps)})
		}
	}
	return out
}

// matchApps are the applications a path is matched as: the family of an
// inferred target, the named application, or none.
func (p *Path) matchApps() []string {
	if len(p.AppFamily) > 0 {
		return p.AppFamily
	}
	if p.Application != "" {
		return []string{p.Application}
	}
	return nil
}

// appPortsView applies a rule's application-default service to a port-only
// request. Inside that service, application identification remains unknown.
func appPortsView(v view, r *firemon.SecurityRule, ports traffic.ServiceSet, p *Path) view {
	if v.bound.Overlaps(p.Policy) && !p.Policy.Service.Intersect(v.bound.Service).Subtract(ports).IsEmpty() &&
		!slices.ContainsFunc(p.AppPorts, func(a AppPorts) bool { return a.Rule == r }) {
		p.AppPorts = append(p.AppPorts, AppPorts{Rule: r, Ports: ports})
	}
	v.bound.Service = v.bound.Service.Intersect(ports)
	v.match.Service = v.match.Service.Intersect(ports)
	if v.bound.IsEmpty() {
		return view{skip: true}
	}
	return v
}

// domainView adapts the view of a rule or policy route to a domain target:
// its domain patterns match the name, its addresses match through the
// resolution, and an unresolved name, which leaves by the default route,
// may be any address that route forwards (dst).
func domainView(v view, covered, possible traffic.AddressSet, resolved bool, dst traffic.AddressSet) view {
	v.bound.Dst = v.match.Dst.Union(possible)
	v.match.Dst = v.match.Dst.Union(covered)
	v.certain.Dst = v.certain.Dst.Union(covered)
	if !v.bound.Dst.Overlaps(dst) {
		return view{skip: true}
	}
	if !resolved {
		// One unresolved name represents a single target. A partial IP
		// overlap leaves its membership unknown throughout this route.
		if !v.certain.Dst.ContainsSet(dst) {
			v.certain = traffic.Space{}
		}
		if !v.match.Dst.ContainsSet(dst) {
			v.bound.Dst, v.decidable = dst, false
		}
	} else if v.decidable && !v.match.Dst.ContainsSet(dst.Intersect(v.bound.Dst)) {
		// Only some names in a wildcard target match this rule. Definite
		// literal addresses can still decide their part of the request.
		v.certain, v.decidable = v.match, false
	}
	return v
}
