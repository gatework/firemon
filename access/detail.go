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
	Name        string   `json:"name,omitempty"`
	// RuleNumber is the one-based place in the rule list: rules match in
	// order, the first that matches decides.
	RuleNumber   int                 `json:"rule_number"`
	Action       firemon.Action      `json:"action"`
	Scope        firemon.ZoneScope   `json:"zone_scope,omitzero"`
	From         []string            `json:"from,omitempty"`
	To           []string            `json:"to,omitempty"`
	Source       []Object            `json:"source,omitempty"`
	Destination  []Object            `json:"destination,omitempty"`
	NegateSource bool                `json:"negate_source,omitempty"`
	NegateDest   bool                `json:"negate_destination,omitempty"`
	Services     []Object            `json:"services,omitempty"`
	Applications []string            `json:"applications,omitempty"`
	Conditions   []firemon.Condition `json:"conditions,omitempty"`
	Incomplete   string              `json:"incomplete,omitempty"`
	Schedule     *Object             `json:"schedule,omitempty"`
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
	Group bool `json:"-"`
	// Missing reports a name the configuration does not define.
	Missing bool `json:"missing,omitempty"`
	// Reference is "cycle" for a membership cycle or "previous" for a group already expanded within this root object.
	Reference string `json:"reference,omitempty"`
	// Matched reports that the object holds part of the request: the one
	// to look at among many.
	Matched bool `json:"matched,omitempty"`
}

// RuleDefinitions returns configured rules in device order with expanded objects.
func RuleDefinitions(fw *firemon.Firewall, ids []string) []RuleDetail {
	return details(fw, ids, nil)
}

// details returns the definitions of the rules with the given IDs, in
// rule order, each once; objects holding part of the traffic each rule
// decides (decided[id]) are marked.
func details(fw *firemon.Firewall, ids []string, decided map[string]traffic.Space) []RuleDetail {
	if fw == nil || len(ids) == 0 {
		return nil
	}
	cfg := fw.Config()
	x := newExpander(fw, cfg)
	var out []RuleDetail
	for _, r := range fw.Rules() {
		if !slices.Contains(ids, r.ID()) {
			continue
		}
		s := r.Spec()
		d := RuleDetail{
			RuleID: s.ID, ObjectLines: cfg.RuleObjectSource(s), ConfigLines: cfg.Source[firemon.SourceKey(firemon.SourceRule, s.ID)], Name: s.Name, RuleNumber: r.RuleNumber(), Action: s.Action,
			From: s.From, To: s.To, Scope: s.Scope, Incomplete: s.Incomplete, NegateSource: s.NegateSource, NegateDest: s.NegateDestination,
			Applications: s.Applications(), Inspection: s.Inspection, Disabled: s.Disabled, Description: s.Description, Log: s.Log,
		}
		for _, cond := range s.Conditions {
			if cond.Kind != firemon.ConditionApplication {
				d.Conditions = append(d.Conditions, cond)
			}
		}
		hit := decided[s.ID]
		for _, a := range s.Source {
			o, set := x.address(a)
			o.Matched = set.Overlaps(hit.Src)
			d.Source = append(d.Source, o)
		}
		for _, a := range s.Destination {
			o, set := x.address(a)
			o.Matched = set.Overlaps(hit.Dst)
			d.Destination = append(d.Destination, o)
		}
		for _, n := range s.Services {
			o, set := x.service(n, map[string]bool{})
			o.Matched = set.Overlaps(hit.Service)
			d.Services = append(d.Services, o)
		}
		for _, e := range s.ServiceEntries {
			d.Services = append(d.Services, Object{Values: []string{e.String()}, Matched: e.Set().Overlaps(hit.Service)})
		}
		if s.DefaultPorts {
			d.Services = append(d.Services, Object{Values: []string{"application-default"}})
		}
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
}

func newExpander(fw *firemon.Firewall, cfg *firemon.Config) expander {
	x := expander{fw: fw,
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

// address expands an address reference and returns the addresses it
// resolves to; names that do not resolve (domains, filters) add none.
func (x expander) address(ref firemon.AddressRef) (Object, traffic.AddressSet) {
	if ref.IsInline() {
		set, _ := ref.Entry.Set()
		return Object{Values: []string{ref.Entry.String()}}, set
	}
	return x.addressName(ref.Name, map[string]bool{})
}

func (x expander) addressName(name string, seen map[string]bool) (Object, traffic.AddressSet) {
	o := Object{Name: name}
	var set traffic.AddressSet
	a, isAddr := x.addrs[name]
	g, isGroup := x.addrGrps[name]
	switch {
	case isAddr:
		o.Values = entryTexts(a.Entries)
		o.Values = append(o.Values, a.Invalid...)
		set = entriesSet(a.Entries)
	case isGroup:
		o.Group = true
		if reference := groupReference(name, seen); reference != "" {
			o.Reference = reference
			set, _ = x.fw.Address(name)
			return o, set
		}
		o.Values = entryTexts(g.Entries)
		set = entriesSet(g.Entries)
		if g.Filter != "" {
			o.Values = append(o.Values, "filter "+g.Filter)
		}
		for _, m := range g.Members {
			mo, ms := x.addressName(m, seen)
			o.Members = append(o.Members, mo)
			set = set.Union(ms)
		}
		seen[name] = false
	default:
		o.Missing = true
	}
	return o, set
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

// entriesSet is the addresses of entries, exclusions removed.
func entriesSet(es []firemon.AddressEntry) traffic.AddressSet {
	var in, out traffic.AddressSet
	for _, e := range es {
		s, ok := e.Set()
		switch {
		case !ok:
		case e.Exclude:
			out = out.Union(s)
		default:
			in = in.Union(s)
		}
	}
	return in.Subtract(out)
}

func (x expander) service(name string, seen map[string]bool) (Object, traffic.ServiceSet) {
	o := Object{Name: name}
	var set traffic.ServiceSet
	s, isSvc := x.svcs[name]
	g, isGroup := x.svcGrps[name]
	switch {
	case isSvc:
		for _, e := range s.Entries {
			o.Values = append(o.Values, e.String())
			set = set.Union(e.Set())
		}
		o.Values = append(o.Values, s.Invalid...)
	case isGroup:
		o.Group = true
		if reference := groupReference(name, seen); reference != "" {
			o.Reference = reference
			set, _ = x.fw.Service(name)
			return o, set
		}
		for _, m := range g.Members {
			mo, ms := x.service(m, seen)
			o.Members = append(o.Members, mo)
			set = set.Union(ms)
		}
		seen[name] = false
	default:
		o.Missing = true
	}
	return o, set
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

func entryTexts(es []firemon.AddressEntry) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.String())
	}
	return out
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
