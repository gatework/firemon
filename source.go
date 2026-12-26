package firemon

import (
	"slices"
	"strings"
)

// SourceApplicationGroup identifies a recorded application group or filter.
const SourceApplicationGroup = "application-group"

// RuleSource returns the configuration text of a rule as the device wrote
// it, preceded by the objects it names: addresses, services and schedules,
// a group's members before the group, each once, the way a configuration
// defines before it uses. Objects without recorded text (predefined ones)
// are left out. False when the rule has no recorded text.
func (c *Config) RuleSource(id string) ([]string, bool) {
	i := slices.IndexFunc(c.Rules, func(r SecurityRuleSpec) bool { return r.ID == id })
	if i < 0 {
		return nil, false
	}
	rule, ok := c.Source[SourceKey(SourceRule, id)]
	if !ok || len(rule) == 0 {
		return nil, false
	}
	return append(c.RuleObjectSource(c.Rules[i]), rule...), true
}

// RuleObjectSource returns the recorded definitions referenced by a rule,
// with group members before groups. Built-in objects have no definition.
func (c *Config) RuleObjectSource(r SecurityRuleSpec) []string {
	return sourceLines(c.RuleObjectDefinitions(r))
}

// ObjectSource is one complete recorded object definition. Key identifies the
// object within its device, including the namespace (address, service, etc.).
type ObjectSource struct {
	Key   string
	Lines []string
}

// RuleObjectDefinitions groups the native statements by object. This lets a
// report emit each object once without dropping shared syntax such as "exit".
func (c *Config) RuleObjectDefinitions(r SecurityRuleSpec) []ObjectSource {
	w := sourceWriter{c: c, seen: map[string]bool{}}
	w.operands(r.Source, r.Destination)
	for _, s := range r.Services {
		w.service(s)
	}
	for _, app := range r.Applications() {
		w.applicationGroup(app)
	}
	if r.Schedule != "" {
		w.emit(SourceSchedule, r.Schedule)
	}
	return w.out
}

// NATObjectSource returns the recorded address and service definitions used
// by a native NAT rule, including its translated addresses.
func (fw *Firewall) NATObjectSource(rule *NATRule, mapping *StaticMapping) []string {
	w := sourceWriter{c: fw.cfg, seen: map[string]bool{}}
	if rule != nil {
		r := rule.Spec()
		w.operands(r.Source, r.Destination, r.TranslatedSource.Addresses, r.TranslatedDestination.Addresses)
		if name := r.TranslatedSource.InterfaceAddressObject; name != "" {
			w.address(name)
		}
		for _, service := range r.Services {
			w.service(service)
		}
	} else if mapping != nil {
		s := mapping.Spec()
		w.operands([]AddressRef{s.Real, s.Mapped})
	}
	return sourceLines(w.out)
}

func sourceLines(defs []ObjectSource) []string {
	var lines []string
	for _, d := range defs {
		lines = append(lines, d.Lines...)
	}
	return lines
}

// sourceWriter collects object text in definition order.
type sourceWriter struct {
	c    *Config
	seen map[string]bool
	out  []ObjectSource
}

func (w *sourceWriter) operands(lists ...[]AddressRef) {
	for _, list := range lists {
		for _, a := range list {
			if a.Name != "" {
				w.address(a.Name)
			}
		}
	}
}

func (w *sourceWriter) address(name string) {
	if w.seen["a:"+name] {
		return
	}
	w.seen["a:"+name] = true
	if w.predefinedAddress(name) {
		return // built into the device: nothing to define
	}
	if i := slices.IndexFunc(w.c.AddressGroups, func(g AddressGroup) bool { return g.Name == name }); i >= 0 {
		for _, m := range w.c.AddressGroups[i].Members {
			w.address(m)
		}
		if w.emit(SourceAddressGroup, name) {
			return
		}
	}
	w.emit(SourceAddress, name) // StoneOS groups are address blocks too
}

func (w *sourceWriter) service(name string) {
	if w.seen["s:"+name] {
		return
	}
	w.seen["s:"+name] = true
	if slices.ContainsFunc(w.c.Services, func(s Service) bool { return s.Name == name && s.Predefined }) ||
		slices.ContainsFunc(w.c.ServiceGroups, func(g ServiceGroup) bool { return g.Name == name && g.Predefined }) {
		return
	}
	if i := slices.IndexFunc(w.c.ServiceGroups, func(g ServiceGroup) bool { return g.Name == name }); i >= 0 {
		for _, m := range w.c.ServiceGroups[i].Members {
			w.service(m)
		}
		if w.emit(SourceServiceGroup, name) {
			return
		}
	}
	w.emit(SourceService, name)
}

func (w *sourceWriter) applicationGroup(name string) {
	name = strings.ToLower(name)
	key := SourceKey(SourceApplicationGroup, name)
	members, ok := w.c.ApplicationGroups[name]
	if !ok || w.seen[key] {
		return
	}
	w.seen[key] = true
	for _, member := range members {
		w.applicationGroup(member)
	}
	w.emit(SourceApplicationGroup, name)
}

// emit appends an object's text; false when none is recorded.
func (w *sourceWriter) emit(kind, name string) bool {
	lines, ok := w.c.Source[SourceKey(kind, name)]
	if ok {
		w.out = append(w.out, ObjectSource{Key: SourceKey(kind, name), Lines: slices.Clone(lines)})
	}
	return ok
}

func (w *sourceWriter) predefinedAddress(name string) bool {
	return slices.ContainsFunc(w.c.Addresses, func(a Address) bool { return a.Name == name && a.Predefined }) ||
		slices.ContainsFunc(w.c.AddressGroups, func(g AddressGroup) bool { return g.Name == name && g.Predefined })
}
