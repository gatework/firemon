package query

import (
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// webPorts are the ports URL filtering inspects: a target whose
// applications use none of them is not web traffic.
var webPorts = traffic.PortService(traffic.ProtocolTCP, traffic.Port(80)).
	Union(traffic.PortService(traffic.ProtocolTCP, traffic.Port(443))).
	Union(traffic.PortService(traffic.ProtocolTCP, traffic.Port(8080))).
	Union(traffic.PortService(traffic.ProtocolTCP, traffic.Port(8443)))

// conditionView settles a rule's user and URL-category criteria (ADR 0017).
// They are matched against the request's users and categories when given.
// A URL category never matches an identified application that is not web
// traffic. Otherwise the rule is taken not to match and the path records
// the premise. A rule with any other unresolved part is left as it is: a
// possible match.
func (e *Engine) conditionView(r *firemon.SecurityRule, p *Path, v view, named bool) view {
	conds := r.Spec().Conditions
	users := firemon.ConditionValues(conds, firemon.ConditionUser)
	cats := firemon.ConditionValues(conds, firemon.ConditionURLCategory)
	if p.strict || (len(users) == 0 && len(cats) == 0) {
		return v
	}
	settled := []firemon.IssueKind{firemon.IssueKindUser, firemon.IssueKindURLCategory}
	if named {
		settled = append(settled, firemon.IssueKindApplication)
	}
	if p.Domain != "" {
		settled = append(settled, firemon.IssueKindDestinationDomain)
	}
	userMatch := e.userMatch(users, p.users)
	v.userUncertain = userMatch == appliesMaybe
	if !r.DecidableWithout(settled...) {
		return v
	}
	assumed := false
	if len(cats) > 0 {
		switch {
		case named && !e.webTraffic(p):
			return view{skip: true}
		case len(p.urlCategories) == 0:
			assumed = true
		case !anyFold(cats, p.urlCategories):
			return view{skip: true}
		}
	}
	if len(users) > 0 {
		switch {
		case v.userUncertain:
			return v
		case len(p.users) == 0:
			assumed = true
		case userMatch == appliesNo:
			return view{skip: true}
		}
	}
	if assumed {
		if p.Domain != "" && r.Action() == firemon.ActionDeny {
			// An absent identity or category cannot clear an earlier deny
			// when checking access to a named destination.
			v.decidable, v.certain = false, traffic.Space{}
			return v
		}
		return view{skip: true, assumed: true, bound: v.bound}
	}
	// Every criterion holds: the rule is exact on this target, unless the
	// application or domain view left it undecidable for other reasons.
	v.decidable = v.decidable || r.DecidableWithout(settled...)
	return v
}

// userMatch compares the identity supplied for this source with the rule.
// A known-user selector includes mapped users, their groups and pre-logon.
// A class alone gives no evidence of a particular name or group.
func (e *Engine) userMatch(rule, observed []string) applicability {
	if len(rule) == 0 {
		return appliesYes
	}
	sem := e.fw.Semantics()
	if sem.KnownUser != "" {
		known := func(user string) bool { return strings.EqualFold(user, sem.KnownUser) }
		unknown := func(user string) bool { return strings.EqualFold(user, sem.UnknownUser) }
		if len(observed) == 0 {
			if slices.ContainsFunc(rule, known) || slices.ContainsFunc(rule, unknown) {
				return appliesMaybe
			}
		} else if slices.ContainsFunc(observed, unknown) {
			if slices.ContainsFunc(observed, func(u string) bool { return !unknown(u) }) {
				return appliesMaybe
			}
		} else {
			if slices.ContainsFunc(rule, known) {
				return appliesYes
			}
			if !slices.ContainsFunc(observed, func(u string) bool { return !known(u) }) &&
				slices.ContainsFunc(rule, func(u string) bool { return !unknown(u) }) {
				return appliesMaybe
			}
		}
	}
	if anyFold(rule, observed) {
		return appliesYes
	}
	return appliesNo
}

// webTraffic reports whether the applications of a path may be web
// traffic: they use a web port, or the path is unidentified.
func (e *Engine) webTraffic(p *Path) bool {
	if p.AppUnidentified {
		return true
	}
	return e.webApps(p.matchApps())
}

// webApps reports whether one of apps uses a web port or has unknown ports.
func (e *Engine) webApps(apps []string) bool {
	for _, a := range apps {
		ports, ok := e.fw.ApplicationPorts(a)
		if !ok || ports.Overlaps(webPorts) {
			return true
		}
	}
	return false
}

func anyFold(values, wanted []string) bool {
	return slices.ContainsFunc(values, func(v string) bool {
		return slices.ContainsFunc(wanted, func(w string) bool { return strings.EqualFold(v, w) })
	})
}

// settledKinds are the issue kinds a premise settles on an address target:
// domain names a rule may resolve to, users and URL categories, and
// applications when the target is identified.
func (e *Engine) settledKinds(named bool) []firemon.IssueKind {
	out := []firemon.IssueKind{firemon.IssueKindDomain, firemon.IssueKindDestinationDomain, firemon.IssueKindUser, firemon.IssueKindURLCategory}
	if named {
		out = append(out, firemon.IssueKindApplication)
	}
	return out
}

// byDomain reports a rule with domain names among its operands.
func byDomain(r *firemon.SecurityRule) bool {
	return slices.ContainsFunc(r.Issues(), func(is firemon.Issue) bool {
		return is.Kind == firemon.IssueKindDomain || is.Kind == firemon.IssueKindDestinationDomain
	})
}
