package firemon

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/firemon/traffic"
)

// AppGuess is the application a firewall identifies on part of a service
// when the traffic is the standard application of its ports: the premise
// an operator makes when asking by five-tuple (tcp/22 is SSH).
type AppGuess struct {
	// Service is the part of the requested service this guess covers.
	Service traffic.ServiceSet
	// Apps are the lowercase applications whose standard ports are exactly
	// the most specific ones holding Service (ssh and ssh-putty on tcp/22).
	// Empty means no application of the book uses these ports: the device
	// identifies the traffic as unknown, and rules restricted to
	// applications do not match it.
	Apps []string
}

// Unidentified reports a guess no application of the book claims.
func (g AppGuess) Unidentified() bool { return len(g.Apps) == 0 }

// appClass is a set of standard ports and the applications that use
// exactly those ports.
type appClass struct {
	ports  traffic.ServiceSet
	weight uint64
	apps   []string
}

// compileAppClasses groups the application book by port set, most
// specific (fewest ports) first, then by name, so identification is
// deterministic.
func compileAppClasses(book ServiceBook) []appClass {
	var out []appClass
	for _, name := range book.Names() {
		ports, _ := book.Lookup(name)
		if ports.IsEmpty() || ports.IsAny() {
			continue
		}
		i := slices.IndexFunc(out, func(c appClass) bool { return c.ports.Equal(ports) })
		if i >= 0 {
			out[i].apps = append(out[i].apps, strings.ToLower(name))
			continue
		}
		out = append(out, appClass{ports: ports, weight: serviceWeight(ports), apps: []string{strings.ToLower(name)}})
	}
	slices.SortStableFunc(out, func(a, b appClass) int {
		return cmp.Or(cmp.Compare(a.weight, b.weight), strings.Compare(a.apps[0], b.apps[0]))
	})
	return out
}

// serviceWeight measures how many destination ports a set holds; the
// smaller, the more specific the application.
func serviceWeight(s traffic.ServiceSet) uint64 {
	var w uint64
	for r := range s.All() {
		protocols := uint64(r.ProtocolHigh) - uint64(r.ProtocolLow) + 1
		w += protocols * (uint64(r.Dst.High) - uint64(r.Dst.Low) + 1)
	}
	return w
}

// IdentifyApplications splits s by the standard application of its ports.
// Each port goes to the applications with the fewest standard ports that
// hold it; ports no application claims form an unidentified guess. The
// guesses are disjoint and cover s.
func (fw *Firewall) IdentifyApplications(s traffic.ServiceSet) []AppGuess {
	var out []AppGuess
	rest := s
	for _, c := range fw.appClasses {
		if rest.IsEmpty() {
			break
		}
		part := rest.Intersect(c.ports)
		if part.IsEmpty() {
			continue
		}
		out = append(out, AppGuess{Service: part, Apps: slices.Clone(c.apps)})
		rest = rest.Subtract(c.ports)
	}
	if !rest.IsEmpty() {
		out = append(out, AppGuess{Service: rest})
	}
	return out
}

// ApplicationGroupMembers returns the applications a group
// holds, recursively and lowercase; false when name is not a group.
func (fw *Firewall) ApplicationGroupMembers(name string) ([]string, bool) {
	members, ok := fw.appGroups[strings.ToLower(name)]
	return slices.Clone(members), ok
}

// expandAppGroups resolves static membership. Filters and empty groups have
// no offline enumeration. Keep that uncertainty even in containing groups.
func expandAppGroups(groups map[string][]string, book ServiceBook) (map[string][]string, map[string]bool) {
	lower := make(map[string][]string, len(groups))
	for g, ms := range groups {
		g = strings.ToLower(g)
		lower[g] = slices.Grow(lower[g], len(ms))
		for _, m := range ms {
			lower[g] = append(lower[g], strings.ToLower(m))
		}
	}
	out := make(map[string][]string, len(lower))
	incomplete := make(map[string]bool)
	for g := range lower {
		_, predefined := book.Lookup(g)
		seen := map[string]bool{g: true}
		stack := make(map[string]bool)
		var walk func(string)
		var members []string
		walk = func(name string) {
			children, group := lower[name]
			if !group {
				if _, ok := book.Lookup(name); !ok && !predefined {
					incomplete[g] = true
				}
				return
			}
			if len(children) == 0 {
				incomplete[g] = true
			}
			stack[name] = true
			for _, m := range children {
				if stack[m] {
					incomplete[g] = true
				}
				if seen[m] {
					continue
				}
				seen[m] = true
				members = append(members, m)
				walk(m)
			}
			delete(stack, name)
		}
		walk(g)
		slices.Sort(members)
		out[g] = members
	}
	return out, incomplete
}

// ApplicationsIncomplete reports whether a filter, cycle or unknown group
// member prevents a conclusive comparison with a requested application.
func (r *SecurityRule) ApplicationsIncomplete() bool { return r.appsIncomplete }

// MatchesAnyApplication reports whether the rule admits one of apps,
// through its own list or a group it names. A rule without applications
// admits every application; with apps empty (unidentified traffic) only
// such a rule matches.
func (r *SecurityRule) MatchesAnyApplication(apps []string) bool {
	if len(r.apps) == 0 {
		return true
	}
	for _, a := range apps {
		if slices.Contains(r.appSet, strings.ToLower(a)) {
			return true
		}
	}
	return false
}

// OverlapsApplications reports whether two rules admit a common application,
// including members of distinct application groups.
func (r *SecurityRule) OverlapsApplications(other *SecurityRule) bool {
	return r.appsIncomplete || other.appsIncomplete || len(other.apps) == 0 || r.MatchesAnyApplication(other.appSet)
}

// KnowsApplication reports whether the application book or a declared
// group names app.
func (fw *Firewall) KnowsApplication(app string) bool {
	if _, ok := fw.cfg.Applications.Lookup(app); ok {
		return true
	}
	_, ok := fw.appGroups[strings.ToLower(app)]
	return ok
}

// RuleServices resolves the service operands of r, including the default
// services of the supplied applications that r admits. An incomplete
// object or application book yields the known subset and false.
func (fw *Firewall) RuleServices(r *SecurityRule, apps []string) (traffic.ServiceSet, bool) {
	spec := r.Spec()
	var set traffic.ServiceSet
	exact := len(spec.InvalidServices) == 0
	for _, name := range spec.Services {
		service, ok := fw.services[name]
		exact = exact && ok && service.exact()
		if !service.overstated {
			set = set.Union(service.set)
		}
	}
	for _, e := range spec.ServiceEntries {
		set = set.Union(e.Set())
	}
	if !r.DefaultPorts() {
		if len(spec.Services)+len(spec.ServiceEntries)+len(spec.InvalidServices) == 0 {
			set = traffic.AnyService()
		}
		return set, exact
	}
	admitted := false
	for _, app := range apps {
		if !r.MatchesApplication(app) {
			continue
		}
		admitted = true
		ports, ok := fw.ApplicationPorts(app)
		if !ok || ports.IsEmpty() {
			exact = false
		}
		set = set.Union(ports)
	}
	return set, exact && admitted
}

// ApplicationDisplay returns how the configuration spells app: the
// spelling of the first rule naming it, else app in upper case, the way
// vendors list predefined applications.
func (fw *Firewall) ApplicationDisplay(app string) string {
	if d, ok := fw.appDisplay[strings.ToLower(app)]; ok {
		return d
	}
	return strings.ToUpper(app)
}
