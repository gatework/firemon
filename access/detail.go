package access

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// RuleDetail is the definition of a rule as configured, with every object
// it names expanded to its members, so that an operator can compare it
// with the device line by line.
type RuleDetail struct {
	RuleID string `json:"rule_id"`
	// MatchedRequests are the client packets this rule decided in a search.
	MatchedRequests []Scope `json:"matched_requests,omitempty"`
	// ConfigLines are the rule statements recorded in the configuration snapshot.
	ConfigLines []string `json:"configuration_lines,omitempty"`
	ObjectLines []string `json:"object_configuration_lines,omitempty"`
	// NativeObjects retains block boundaries when rendering several rules together.
	NativeObjects []firemon.ObjectSource `json:"-"`
	Name          string                 `json:"name,omitempty"`
	// RuleNumber is the one-based place in the rule list: rules match in
	// order, the first that matches decides.
	RuleNumber         int                 `json:"rule_number"`
	Action             firemon.Action      `json:"action"`
	Scope              firemon.ZoneScope   `json:"zone_scope,omitzero"`
	From               []string            `json:"from,omitempty"`
	To                 []string            `json:"to,omitempty"`
	Source             []Object            `json:"source,omitempty"`
	Destination        []Object            `json:"destination,omitempty"`
	NegateSource       bool                `json:"negate_source,omitempty"`
	NegateDest         bool                `json:"negate_destination,omitempty"`
	Services           []Object            `json:"services,omitempty"`
	Applications       []string            `json:"applications,omitempty"`
	ApplicationObjects []Object            `json:"application_objects,omitempty"`
	Conditions         []firemon.Condition `json:"conditions,omitempty"`
	Incomplete         string              `json:"incomplete,omitempty"`
	Schedule           *Object             `json:"schedule,omitempty"`
	// Window is the rule's own validity period, when it has one.
	Window   string          `json:"window,omitempty"`
	Disabled bool            `json:"disabled,omitempty"`
	Log      firemon.Logging `json:"logging,omitzero"`
	// Inspection is the security inspection the rule applies.
	Inspection  []string `json:"inspection,omitempty"`
	Description string   `json:"description,omitempty"`
}

// Object is a named object or an inline value. Values are its own
// entries; Members are the objects a group contains, expanded the same
// way.
type Object struct {
	Name    string   `json:"name,omitempty"`
	Values  []string `json:"values,omitempty"`
	Members []Object `json:"members,omitempty"`
	// Group also identifies empty groups and groups containing only inline entries.
	Group bool `json:"group,omitempty"`
	// Missing reports a name the configuration does not define.
	Missing bool `json:"missing,omitempty"`
	// Reference is "cycle" for a membership cycle or "previous" for a group already expanded within this root object.
	Reference string `json:"reference,omitempty"`
	// Matched reports that the object holds part of the request: the one
	// to look at among many.
	Matched bool `json:"matched,omitempty"`
	// MatchedValues lists only directly configured entries used in established decisions.
	MatchedValues []string `json:"matched_values,omitempty"`
}

// RuleDefinitions returns configured rules in device order with expanded objects.
func RuleDefinitions(fw *firemon.Firewall, ids []string) []RuleDetail {
	return details(fw, ids, nil)
}

// details returns the definitions of the rules with the given IDs, in
// rule order, each once; objects holding part of the traffic each rule
// decides (decided[id]) are marked.
func details(fw *firemon.Firewall, ids []string, decided map[string]operandMatch) []RuleDetail {
	if fw == nil || len(ids) == 0 {
		return nil
	}
	cfg := fw.Config()
	x := newExpander(fw, cfg)
	var out []RuleDetail
	seen := make(map[string]bool)
	for _, r := range fw.Rules() {
		if !slices.Contains(ids, r.ID()) {
			continue
		}
		s := r.Spec()
		d := RuleDetail{
			RuleID: s.ID, NativeObjects: cfg.RuleObjectDefinitions(s), ConfigLines: cfg.Source[firemon.SourceKey(firemon.SourceRule, s.ID)], Name: s.Name, RuleNumber: r.RuleNumber(), Action: s.Action,
			From: s.From, To: s.To, Scope: s.Scope, Incomplete: s.Incomplete, NegateSource: s.NegateSource, NegateDest: s.NegateDestination,
			Applications: s.Applications(), Inspection: s.Inspection, Disabled: s.Disabled, Description: s.Description, Log: s.Log,
		}
		for _, definition := range d.NativeObjects {
			if decided == nil || !seen[definition.Key] {
				d.ObjectLines = append(d.ObjectLines, definition.Lines...)
				seen[definition.Key] = true
			}
		}
		for _, cond := range s.Conditions {
			if cond.Kind != firemon.ConditionApplication {
				d.Conditions = append(d.Conditions, cond)
			}
		}
		x.operands(&d, s, decided[s.ID])
		if s.Schedule != "" {
			o := x.schedule(s.Schedule)
			d.Schedule = &o
		}
		if !s.Window.Start.IsZero() || !s.Window.End.IsZero() {
			d.Window = windowText(s.Window)
		}
		out = append(out, d)
	}
	return out
}

type expander struct {
	fw        *firemon.Firewall
	addrs     map[string]firemon.Address
	addrGrps  map[string]firemon.AddressGroup
	svcs      map[string]firemon.Service
	svcGrps   map[string]firemon.ServiceGroup
	schedules map[string]firemon.Schedule
	appGroups map[string][]string
}

func newExpander(fw *firemon.Firewall, cfg *firemon.Config) expander {
	x := expander{fw: fw, appGroups: cfg.ApplicationGroups,
		addrs: map[string]firemon.Address{}, addrGrps: map[string]firemon.AddressGroup{},
		svcs: map[string]firemon.Service{}, svcGrps: map[string]firemon.ServiceGroup{}, schedules: map[string]firemon.Schedule{},
	}
	for _, a := range cfg.Addresses {
		x.addrs[a.Name] = a
	}
	for _, g := range cfg.AddressGroups {
		x.addrGrps[g.Name] = g
	}
	for _, s := range cfg.Services {
		x.svcs[s.Name] = s
	}
	for _, g := range cfg.ServiceGroups {
		x.svcGrps[g.Name] = g
	}
	for _, s := range cfg.Schedules {
		x.schedules[s.Name] = s
	}
	return x
}

func (x expander) operands(d *RuleDetail, s firemon.SecurityRuleSpec, hit operandMatch) {
	if s.NegateSource {
		hit.src = addressMatch{}
	}
	if s.NegateDestination {
		hit.dst = addressMatch{}
	}
	for _, a := range s.Source {
		d.Source = append(d.Source, x.address(a, hit.src))
	}
	for _, a := range s.Destination {
		d.Destination = append(d.Destination, x.address(a, hit.dst))
	}
	for _, n := range s.Services {
		d.Services = append(d.Services, x.service(n, hit.service, map[string]bool{}))
	}
	for _, e := range s.ServiceEntries {
		var o Object
		o.value(e.String(), e.Set().Overlaps(hit.service))
		d.Services = append(d.Services, o)
	}
	if s.DefaultPorts {
		var o Object
		matched := false
		for app, services := range hit.apps {
			if ports, ok := x.fw.ApplicationPorts(app); ok && ports.Overlaps(services) {
				matched = true
				break
			}
		}
		o.value("application-default", matched)
		d.Services = append(d.Services, o)
	}
	for _, app := range d.Applications {
		d.ApplicationObjects = append(d.ApplicationObjects, x.application(app, hit.apps, map[string]bool{}))
	}
}

func (x expander) address(ref firemon.AddressRef, m addressMatch) Object {
	if ref.IsInline() {
		var o Object
		o.value(ref.Entry.String(), m.matches(ref.Entry, x.fw.Semantics()))
		return o
	}
	return x.addressName(ref.Name, m, map[string]bool{})
}

func (x expander) addressName(name string, m addressMatch, seen map[string]bool) Object {
	o := Object{Name: name}
	if a, ok := x.addrs[name]; ok {
		x.entries(&o, a.Entries, m.restrict(a.Entries))
		o.Values = append(o.Values, a.Invalid...)
		return o
	}
	g, ok := x.addrGrps[name]
	if !ok {
		o.Missing = true
		return o
	}
	o.Group = true
	if o.Reference = groupReference(name, seen); o.Reference != "" {
		return o
	}
	m = m.restrict(g.Entries)
	x.entries(&o, g.Entries, m)
	o.Values = append(o.Values, g.Invalid...)
	if g.Filter != "" {
		o.Values = append(o.Values, "filter "+g.Filter)
	}
	for _, member := range g.Members {
		o.member(x.addressName(member, m, seen))
	}
	seen[name] = false
	return o
}

func (x expander) entries(o *Object, entries []firemon.AddressEntry, m addressMatch) {
	for _, e := range entries {
		o.value(e.String(), m.matches(e, x.fw.Semantics()))
	}
}

// groupReference bounds expansion by the number of distinct groups. Active
// ancestors indicate a cycle; completed groups have already shown their values.
func groupReference(name string, seen map[string]bool) string {
	if active, ok := seen[name]; ok {
		if active {
			return "cycle"
		}
		return "previous"
	}
	seen[name] = true
	return ""
}

func (x expander) service(name string, match traffic.ServiceSet, seen map[string]bool) Object {
	o := Object{Name: name}
	if svc, ok := x.svcs[name]; ok {
		for _, e := range svc.Entries {
			o.value(e.String(), e.Set().Overlaps(match))
		}
		o.Values = append(o.Values, svc.Invalid...)
		return o
	}
	g, ok := x.svcGrps[name]
	if !ok {
		o.Missing = true
		return o
	}
	o.Group = true
	if o.Reference = groupReference(name, seen); o.Reference != "" {
		return o
	}
	for _, member := range g.Members {
		o.member(x.service(member, match, seen))
	}
	seen[name] = false
	return o
}

func (x expander) application(name string, apps map[string]traffic.ServiceSet, seen map[string]bool) Object {
	o := Object{Name: name}
	key := strings.ToLower(name)
	members, group := x.appGroups[key]
	if _, ok := apps[key]; ok {
		o.Matched = true
		o.MatchedValues = []string{name}
	}
	if !group {
		o.Values = []string{name}
		return o
	}
	o.Group = true
	if o.Reference = groupReference(key, seen); o.Reference != "" {
		return o
	}
	for _, member := range members {
		o.member(x.application(member, apps, seen))
	}
	seen[key] = false
	return o
}

func (x expander) schedule(name string) Object {
	s, ok := x.schedules[name]
	if !ok {
		return Object{Name: name, Missing: true}
	}
	o := Object{Name: name}
	for _, w := range s.Windows {
		o.Values = append(o.Values, windowText(w))
	}
	for _, r := range s.Recurrences {
		o.Values = append(o.Values, recurrenceText(r))
	}
	if s.Unsupported != "" {
		o.Values = append(o.Values, s.Unsupported)
	}
	return o
}

func windowText(w firemon.TimeWindow) string {
	const layout = "2006-01-02 15:04:05"
	from, to := "", ""
	if !w.Start.IsZero() {
		from = w.Start.Format(layout)
	}
	if !w.End.IsZero() {
		to = w.End.Format(layout)
	}
	switch {
	case from == "":
		return "until " + to
	case to == "":
		return "from " + from
	default:
		return from + " ~ " + to
	}
}

func recurrenceText(r firemon.Recurrence) string {
	days := make([]string, len(r.Days))
	for i, d := range r.Days {
		days[i] = d.String()[:3]
	}
	day := "daily"
	if len(days) > 0 {
		day = strings.Join(days, ",")
	}
	clock := func(d time.Duration) string { return fmt.Sprintf("%02d:%02d", int(d.Hours()), int(d.Minutes())%60) }
	return day + " " + clock(r.Start) + "-" + clock(r.End)
}
