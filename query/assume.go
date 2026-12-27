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

// AssumedSelectors returns the rule's users and URL categories left
// unspecified on this path. Call it for a rule from Decision.Conditional
// to distinguish these premises from selectors the request settled.
func (p *Path) AssumedSelectors(r *firemon.SecurityRule) (users, categories []string) {
	if p.strict {
		return nil, nil
	}
	conds := r.Spec().Conditions
	if len(p.users) == 0 {
		users = firemon.ConditionValues(conds, firemon.ConditionUser)
	}
	if len(p.urlCategories) == 0 {
		categories = firemon.ConditionValues(conds, firemon.ConditionURLCategory)
	}
	return users, categories
}

// AssumedSchedule reports whether the evaluation instant kept this
// conditional rule inactive. A rule with an active schedule can still
// be conditional on user, URL category or domain alone.
func (p *Path) AssumedSchedule(r *firemon.SecurityRule) bool {
	return slices.Contains(p.offSchedule, r)
}

// conditionView checks supplied users and URL categories in both modes.
// Only an absent criterion can become a premise. An explicit category
// takes precedence over an application inferred from ports (ADR 0017).
func (e *Engine) conditionView(r *firemon.SecurityRule, p *Path, v view, named bool) view {
	conds := r.Spec().Conditions
	for _, c := range conds {
		if len(c.Values) == 0 && (c.Kind == firemon.ConditionUser || c.Kind == firemon.ConditionURLCategory) {
			// Raw text alone cannot establish whether a selector matches.
			v.conditionUncertain = true
			return v
		}
	}
	users := firemon.ConditionValues(conds, firemon.ConditionUser)
	cats := firemon.ConditionValues(conds, firemon.ConditionURLCategory)
	if len(users) == 0 && len(cats) == 0 {
		return v
	}
	userMatch := e.userMatch(users, p.users)
	if len(p.users) > 0 && userMatch == appliesNo {
		return view{skip: true}
	}
	if len(cats) > 0 {
		if len(p.urlCategories) > 0 && !anyFold(cats, p.urlCategories) {
			return view{skip: true}
		}
		if named && (!p.AppInferred || len(p.urlCategories) == 0) && !e.webTraffic(p) {
			return view{skip: true, appExcluded: true, bound: v.bound}
		}
	}
	v.conditionUncertain = userMatch == appliesMaybe ||
		len(users) > 0 && len(p.users) == 0 || len(cats) > 0 && len(p.urlCategories) == 0
	settled := []firemon.IssueKind{firemon.IssueKindUser, firemon.IssueKindURLCategory}
	if named {
		settled = append(settled, firemon.IssueKindApplication)
	}
	if p.Domain != "" {
		settled = append(settled, firemon.IssueKindDestinationDomain)
	}
	if !v.conditionUncertain {
		v.decidable = r.DecidableWithout(settled...)
		return v
	}
	// Neither an ambiguous identity nor a missing selector on an earlier
	// deny for a named destination can be dismissed under a premise.
	if p.strict || userMatch == appliesMaybe || p.Domain != "" && r.Action() == firemon.ActionDeny {
		return v
	}
	if p.Domain == "" {
		settled = append(settled, firemon.IssueKindDomain, firemon.IssueKindDestinationDomain)
	}
	if r.DecidableWithout(settled...) {
		return view{skip: true, assumed: true, bound: v.bound}
	}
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

// addressView restores definite address membership after all narrowing
// criteria have matched this target. A positive name can add addresses,
// but a negated name or a separate domain criterion can remove them.
func addressView(v view, r *firemon.SecurityRule, named, assume bool) view {
	if v.decidable || v.conditionUncertain {
		return v
	}
	settled := []firemon.IssueKind{firemon.IssueKindUser, firemon.IssueKindURLCategory, firemon.IssueKindDomain, firemon.IssueKindDestinationDomain}
	if named {
		settled = append(settled, firemon.IssueKindApplication)
	}
	spec := r.Spec()
	if spec.NegateSource || spec.NegateDestination || !r.DecidableWithout(settled...) {
		return v
	}
	if !slices.ContainsFunc(spec.Conditions, func(c firemon.Condition) bool { return c.Kind == firemon.ConditionDomain }) {
		v.certain = v.match
	}
	v.domainPremise = assume
	return v
}
