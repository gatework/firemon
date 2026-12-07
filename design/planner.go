package design

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// ErrUnverifiable reports that no candidate change passed verification.
var ErrUnverifiable = errors.New("design: no verifiable change")

// Planner designs plans for one firewall. It is safe for concurrent use.
type Planner struct {
	fw        *firemon.Firewall
	naming    Naming
	now       func() time.Time
	threshold int
	caps      firemon.Capabilities
}

// New returns a planner for fw.
func New(fw *firemon.Firewall, opts Options) *Planner {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	threshold := opts.GroupThreshold
	if threshold == 0 {
		threshold = DefaultGroupThreshold
	}
	return &Planner{fw: fw, naming: opts.Naming.withDefaults(), now: now, threshold: threshold, caps: opts.Capabilities}
}

// accessGap is what one zone pair must newly permit.
type accessGap struct {
	from, to        string
	trafficToPermit traffic.Region        // policy-space packets to open
	scope           traffic.Region        // policy-space packets of the intent on this pair
	conflict        traffic.Region        // packets that must stay as they are: specific denies and undecidable parts
	firstDenyRule   *firemon.SecurityRule // first deny deciding the need; nil means end
	// bypass are the deny rules the new rules go before: definite denies
	// and denies that match applications, URL categories or users first.
	bypass []*firemon.SecurityRule
	// opens and keeps gather the disjoint pieces of one path for region
	// and conflict, merged once the path is classified.
	opens, keeps []traffic.Space
}

// Plan designs the changes that permit intent and, when it asks for one,
// translate it. The NAT part comes first: access is then designed on the
// configuration with the NAT change, for the traffic as it arrives.
func (p *Planner) Plan(intent Intent) (*Plan, error) {
	return p.PlanContext(context.Background(), intent)
}

// PlanContext designs an access change, checking cancellation between candidate proofs.
func (p *Planner) PlanContext(ctx context.Context, intent Intent) (*Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	intent = cloneIntent(intent)
	at := p.now()
	frozen := *p
	frozen.now = func() time.Time { return at }
	plan, err := frozen.plan(ctx, intent)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan.Intent = cloneIntent(intent)
	plan.VirtualSystem = p.fw.VirtualSystem()
	if err := plan.recordPart(p, intent, at); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return plan, nil
}

func (p *Planner) plan(ctx context.Context, intent Intent) (*Plan, error) {
	if gaps := p.fw.EvaluationGaps(); len(gaps) > 0 {
		return p.unsettled(intent, gaps[0].Reason), nil
	}
	if why := p.normalizeExpiry(&intent, p.now()); why != "" {
		return p.unsettled(intent, why), nil
	}
	if intent.NAT == nil || intent.NAT.Mode == NATModeUnset {
		return p.planAccess(ctx, intent)
	}
	if len(intent.Applications)+len(intent.DstDomains)+len(intent.Users)+len(intent.URLCategories) != 0 {
		return p.unsettled(intent, "cannot prove NAT for this conditional request"), nil
	}
	at := p.now()
	out, changes, access := p.planNAT(ctx, intent, at)
	plan := &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint(), NAT: &out}
	switch out.Status {
	case NATStatusNeedsAddress, NATStatusIndeterminate:
		plan.Status = StatusIndeterminate
		plan.Unknown = append(plan.Unknown, "NAT: "+out.Reason)
		return plan, nil
	case NATStatusConflict:
		plan.Status = StatusConflict
		return plan, nil
	case NATStatusSatisfied:
		ap, err := p.planAccess(ctx, access)
		if err != nil {
			return nil, err
		}
		ap.Intent, ap.NAT = intent, &out
		return ap, nil
	case NATStatusAdded, NATStatusUnset:
	}
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return nil, err
	}
	withNAT, err := firemon.Compile(cfg)
	if err != nil {
		return nil, err
	}
	sub := &Planner{fw: withNAT, naming: p.naming, now: func() time.Time { return at }, threshold: p.threshold, caps: p.caps}
	ap, err := sub.planAccess(ctx, access)
	if err != nil {
		return nil, err
	}
	ap.Intent, ap.Baseline, ap.NAT = intent, plan.Baseline, &out
	ap.Changes = append(changes, ap.Changes...)
	if ap.Status == StatusNoChange {
		ap.Status = StatusChange
	}
	return ap, nil
}

// planAccess designs the security rule changes that permit intent.
func (p *Planner) planAccess(ctx context.Context, intent Intent) (*Plan, error) {
	at := p.now()
	intent, until, why := p.temporary(intent, at)
	if why != "" {
		return p.unsettled(intent, why), nil
	}
	res, err := p.engine(p.fw, intent).QueryContext(ctx, intent.proofRequest(at))
	if err != nil {
		return nil, err
	}
	plan := &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint()}
	if len(res.UnknownZones) > 0 {
		return p.unsettled(intent, "unknown security zone: "+strings.Join(res.UnknownZones, ", ")), nil
	}
	if res.Incomplete {
		return p.unsettled(intent, "the evaluation budget did not cover the entire request"), nil
	}
	if res.Verdict == query.VerdictAllowed {
		plan.Status, plan.Verified = StatusNoChange, true
		plan.access = []accessProof{{intent: cloneIntent(intent), full: true}}
		return plan, nil
	}
	if why := p.selectorLimit(intent); why != "" {
		return p.unsettled(intent, why), nil
	}
	needs := p.needs(res, intent, plan)
	if len(needs) == 0 {
		// Nothing can be opened: no change is proved to permit the intent.
		plan.Status = p.blockedStatus(plan)
		return plan, nil
	}
	cat := newCatalog(p.fw, p.naming)
	cat.threshold = p.threshold
	// Every trial is verified with the catalog's changes: the schedule a
	// temporary access creates goes first.
	cat.created = append(cat.created, until...)
	var ruleChanges []Change
	var opened []accessGap
	for _, n := range needs {
		changes, err := p.open(ctx, n, intent, cat, at, plan)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, cancelErr
		}
		if err != nil {
			// One zone pair that cannot be opened safely does not hide the
			// plan for the others.
			plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+err.Error())
			continue
		}
		ruleChanges = append(ruleChanges, changes...)
		opened = append(opened, n)
		plan.recordRuleEffects(p.fw, n, changes)
	}
	plan.Status = StatusChange
	if len(plan.Conflicts) > 0 || len(plan.Unknown) > 0 {
		plan.Status = p.blockedStatus(plan)
	}
	if len(ruleChanges) > 0 {
		plan.Changes = slices.Concat(cat.created, ruleChanges)
		err := p.verify(ctx, plan.Changes, intent, opened, at)
		plan.Verified, plan.VerifyError = err == nil, errorText(err)
		if plan.Verified {
			plan.access = []accessProof{{intent: cloneIntent(intent), opened: opened, full: plan.Status == StatusChange}}
		}
	}
	return plan, nil
}

// normalizeExpiry checks the remaining window against the device's precision.
func (p *Planner) normalizeExpiry(intent *Intent, at time.Time) string {
	if intent.Until.IsZero() {
		return ""
	}
	if !at.Before(intent.Until) {
		return "the requested access has expired"
	}
	precision := time.Minute
	if p.caps.RuleWindows {
		precision = time.Second
	}
	if !intent.Until.Equal(intent.Until.Truncate(precision)) {
		return "the device cannot represent the exact expiry"
	}
	intent.Until = intent.Until.In(p.fw.Location())
	return ""
}

// temporary picks the device representation of an expiry while keeping the original intent intact.
func (p *Planner) temporary(intent Intent, at time.Time) (Intent, []Change, string) {
	if !intent.Until.IsZero() && intent.Schedule != "" {
		return intent, nil, "a schedule with a separate expiry needs review"
	}
	var until []Change
	if !intent.Until.IsZero() && !p.caps.RuleWindows && intent.Schedule == "" {
		// The vendor's rules carry no validity window: a one-time schedule
		// ends the access instead.
		s := untilSchedule(at.In(p.fw.Location()), intent.Until)
		if existing, exists := p.scheduleNamed(s.Name); exists {
			if existing.Unsupported != "" || len(existing.Recurrences) != 0 || len(existing.Windows) != 1 ||
				!existing.Windows[0].Contains(at) || !existing.Windows[0].End.Equal(intent.Until) {
				return intent, nil, "the existing temporary schedule has a different validity window"
			}
		} else {
			until = append(until, AddSchedule{Schedule: s})
		}
		intent.Schedule = s.Name
	}
	return intent, until, ""
}

func (p *Planner) unsettled(intent Intent, why string) *Plan {
	return &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint(), Status: StatusIndeterminate, Unknown: []string{why}, VerifyError: why}
}

// selectorLimit identifies selectors for which this planner cannot prove
// that every packet outside the requested scope keeps its decision.
func (p *Planner) selectorLimit(intent Intent) string {
	switch {
	case len(intent.DstDomains) > 0:
		return "a change matching a destination domain needs review"
	case len(intent.Users) > 0 || len(intent.URLCategories) > 0:
		return "a change matching a user or URL category needs review"
	case len(intent.Applications) > 1:
		return "a change matching multiple application targets needs review"
	case len(intent.Applications) == 1:
		app := intent.Applications[0]
		if _, ok := p.fw.ApplicationPorts(app); !ok || strings.TrimSpace(app) == "" || strings.EqualFold(app, "any") {
			return "the target has no verifiable application signature for " + app
		}
	}
	return ""
}

// engine evaluates fw for intent over the period the access must hold:
// from now on, within the intent's schedule and before its end. A timed
// rule that is in force only part of that period counts against the
// access: such a deny blocks it and such a permit does not grant it.
func (p *Planner) engine(fw *firemon.Firewall, intent Intent) *query.Engine {
	at := p.now()
	return query.New(fw, query.Options{
		Now: p.now, Schedules: query.ScheduleWorstCase,
		Activity: activities(fw, intent, at),
	})
}

// activities classifies every timed rule of fw over the period of intent.
// A rule whose activity cannot be proved is partial.
func activities(fw *firemon.Firewall, intent Intent, at time.Time) func(*firemon.SecurityRule) query.Activity {
	schedule := intent.Schedule
	if schedule != "" && !hasSchedule(fw, schedule) && !intent.Until.IsZero() {
		// The one-time schedule of a temporary access is not created
		// yet: the period is bounded by Until alone.
		schedule = ""
	}
	out := map[*firemon.SecurityRule]query.Activity{}
	for _, r := range fw.Rules() {
		if r.Ignored() || !r.Scheduled() {
			continue
		}
		out[r] = activity(fw, r, schedule, intent.Until, at)
	}
	return func(r *firemon.SecurityRule) query.Activity { return out[r] }
}

func activity(fw *firemon.Firewall, r *firemon.SecurityRule, schedule string, until, at time.Time) query.Activity {
	times, err := fw.PolicyTimes(at, schedule, []*firemon.SecurityRule{r})
	if err != nil || !r.Decidable() {
		return query.ActivityPartial
	}
	var active, inactive bool
	for _, t := range times {
		if !until.IsZero() && !t.Before(until) {
			continue
		}
		if r.ActiveAt(t) {
			active = true
		} else {
			inactive = true
		}
	}
	switch {
	case active && !inactive:
		return query.ActivityAlways
	case inactive && !active:
		return query.ActivityNever
	}
	return query.ActivityPartial
}

func hasSchedule(fw *firemon.Firewall, name string) bool {
	return slices.ContainsFunc(fw.Config().Schedules, func(s firemon.Schedule) bool { return s.Name == name })
}

func (p *Planner) blockedStatus(plan *Plan) Status {
	if len(plan.Unknown) > 0 {
		return StatusIndeterminate
	}
	return StatusConflict
}

// needs collects, per zone pair, the packets to open, the conflicts to keep
// and the placement of new rules.
func (p *Planner) needs(res *query.Result, intent Intent, plan *Plan) []accessGap {
	if !res.Unrouted.IsEmpty() {
		plan.Unknown = append(plan.Unknown, "unrouted destinations "+res.Unrouted.String())
	}
	var out []accessGap
	for _, path := range res.Paths {
		i := slices.IndexFunc(out, func(n accessGap) bool { return n.from == path.From && n.to == path.To })
		if i < 0 {
			out = append(out, accessGap{from: path.From, to: path.To})
			i = len(out) - 1
		}
		n := &out[i]
		n.scope = n.scope.Add(path.Policy)
		if len(path.NATUncertain) > 0 {
			// The packets the rules see depend on NAT that cannot be
			// decided: nothing on this path is opened blindly.
			plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": NAT may apply ("+natIDs(path.NATUncertain)+")")
			n.conflict = n.conflict.Add(path.Policy)
			continue
		}
		// The decisions of one path are disjoint: they are gathered on a
		// scratch need without overlap checks and merged once per path.
		scratch := accessGap{from: n.from, to: n.to, firstDenyRule: n.firstDenyRule, bypass: n.bypass}
		for _, d := range path.Decisions {
			p.classify(&scratch, d, intent, plan)
		}
		n.trafficToPermit = n.trafficToPermit.Union(traffic.DisjointRegion(scratch.opens...))
		n.conflict = n.conflict.Union(traffic.DisjointRegion(scratch.keeps...))
		n.firstDenyRule, n.bypass = scratch.firstDenyRule, scratch.bypass
	}
	if p.fw.Semantics().PortServicesOnly {
		for i := range out {
			p.dropPortless(&out[i], plan, intent)
		}
	}
	return slices.DeleteFunc(out, func(n accessGap) bool { return n.trafficToPermit.IsEmpty() })
}

var portProtocols = traffic.ProtocolService(traffic.ProtocolTCP).Union(traffic.ProtocolService(traffic.ProtocolUDP)).Union(traffic.ProtocolService(traffic.ProtocolSCTP))

// dropPortless retains a portless need when the requested application's
// default service expresses the entire piece exactly.
func (p *Planner) dropPortless(n *accessGap, plan *Plan, intent Intent) {
	var kept, unsupported []traffic.Space
	for _, s := range n.trafficToPermit.Spaces() {
		if p.applicationDefault(intent, s.Service) {
			kept = append(kept, s)
			continue
		}
		other := s
		other.Service = s.Service.Subtract(portProtocols)
		s.Service = s.Service.Intersect(portProtocols)
		kept, unsupported = append(kept, s), append(unsupported, other)
	}
	if rest := traffic.DisjointRegion(unsupported...); !rest.IsEmpty() {
		plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+rest.String()+" needs an application match (no port service)")
		n.trafficToPermit = traffic.DisjointRegion(kept...)
	}
}

func (p *Planner) classify(n *accessGap, d query.Decision, intent Intent, plan *Plan) {
	if r := possibleDeny(d); r != nil {
		// Authorizing an explicit exception does not establish that an
		// unresolved identity, application or object matches the request.
		n.keeps = append(n.keeps, d.Space.Spaces()...)
		plan.Unknown = append(plan.Unknown, d.Space.String()+": deny rule "+r.ID()+" has unresolved match conditions")
		plan.Conflicts = append(plan.Conflicts, Conflict{RuleID: r.ID(), From: n.from, To: n.to, Space: d.Space, Text: d.Space.String()})
		return
	}
	outcome := d.Outcome
	switch {
	case outcome == query.OutcomeUnknown && onlyPermits(d.Possible):
		// Undecidable permit rules can only allow more; plan as if the
		// final decision applied and say so.
		outcome = d.FallbackOutcome
		if outcome != query.OutcomePermit {
			plan.Warnings = append(plan.Warnings, d.Space.String()+" may already be permitted by undecidable rules "+ruleIDs(d.Possible))
		}
	}
	switch outcome {
	case query.OutcomeDefault:
		n.opens = append(n.opens, d.Space.Spaces()...)
	case query.OutcomeDeny:
		if !intent.Override && !p.finalCatchAll(d.Rule) {
			n.keeps = append(n.keeps, d.Space.Spaces()...)
			plan.Conflicts = append(plan.Conflicts, Conflict{RuleID: d.Rule.ID(), From: n.from, To: n.to, Space: d.Space, Text: d.Space.String()})
			return
		}
		n.opens = append(n.opens, d.Space.Spaces()...)
		n.goBefore(d.Rule)
	case query.OutcomeUnknown:
		// A rule that may match first could decide all of it, as an
		// application deny on a port no application claims (ADR 0017).
		plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+d.Space.String()+" may be decided by rules "+ruleIDs(d.Possible))
		n.keeps = append(n.keeps, d.Space.Spaces()...) // never opened blindly
	case query.OutcomePermit, query.OutcomeUnset:
	}
}

func possibleDeny(d query.Decision) *firemon.SecurityRule {
	for _, rules := range [][]*firemon.SecurityRule{d.Possible, d.Assumed} {
		for _, r := range rules {
			if r.Action() == firemon.ActionDeny {
				return r
			}
		}
	}
	return nil
}

// goBefore places the need's new rules before deny rule r, when r comes
// earlier than the current place, and records that they bypass it.
func (n *accessGap) goBefore(r *firemon.SecurityRule) {
	if n.firstDenyRule == nil || r.RuleNumber() < n.firstDenyRule.RuleNumber() {
		n.firstDenyRule = r
	}
	if !slices.Contains(n.bypass, r) {
		n.bypass = append(n.bypass, r)
	}
}

func onlyPermits(rules []*firemon.SecurityRule) bool {
	for _, r := range rules {
		if r.Action() != firemon.ActionPermit {
			return false
		}
	}
	return len(rules) > 0
}

func ruleIDs(rules []*firemon.SecurityRule) string {
	ids := make([]string, len(rules))
	for i, r := range rules {
		ids[i] = r.ID()
	}
	return strings.Join(ids, ",")
}

// finalCatchAll identifies the terminal default-style deny. Other explicit
// denies require an authorized exception.
func (p *Planner) finalCatchAll(r *firemon.SecurityRule) bool {
	m, s := r.Match(), r.Spec()
	anyFamily := func(a traffic.AddressSet) bool {
		return a.ContainsSet(traffic.AnyIPv4()) || a.ContainsSet(traffic.AnyIPv6())
	}
	if !r.Decidable() || r.Scheduled() || !anyFamily(m.Src) || !anyFamily(m.Dst) || !m.Service.IsAny() ||
		len(s.From) != 0 || len(s.To) != 0 || s.Scope != firemon.ZoneScopeAny {
		return false
	}
	for _, later := range p.fw.Rules()[r.RuleNumber():] {
		if !later.Ignored() {
			return false
		}
	}
	return true
}

// extendable reports whether growing r cannot affect other zone pairs and
// r's match is exact and unconditional.
func extendable(r *firemon.SecurityRule, from, to string, intent Intent) bool {
	s := r.Spec()
	return len(intent.Applications) == 0 && r.Action() == firemon.ActionPermit && r.Decidable() && !r.Ignored() && sameTime(r, intent) &&
		slices.Equal(s.From, []string{from}) && slices.Equal(s.To, []string{to}) &&
		!s.NegateSource && !s.NegateDestination && len(s.ServiceEntries) == 0 && len(s.Applications()) == 0
}

// sameTime reports whether r is in force exactly when the intent asks:
// growing a rule extends the new traffic to the rule's own schedule, so a
// permanent intent grows only permanent rules and a scheduled one only rules
// on the same schedule.
func sameTime(r *firemon.SecurityRule, intent Intent) bool {
	s := r.Spec()
	if s.Window != (firemon.TimeWindow{}) || !intent.Until.IsZero() {
		return false
	}
	return s.Schedule == intent.Schedule
}

func (p *Planner) newRule(n accessGap, s traffic.Space, intent Intent, cat *catalog) AddRule {
	index := cat.nextRule()
	name := p.naming.Rule(intent, index)
	if intent.Name == "" {
		name = cat.dated("P", p.now()) // P-20261118-001: the day and its sequence
	}
	r := firemon.SecurityRuleSpec{
		Name: cat.unique(name), Description: intent.Description,
		From: []string{n.from}, To: []string{n.to}, Action: firemon.ActionPermit, Schedule: intent.Schedule,
		Conditions: firemon.WithApplications(nil, intent.Applications),
	}
	if !intent.Until.IsZero() && p.caps.RuleWindows && intent.Schedule == "" {
		r.Window = firemon.TimeWindow{End: intent.Until}
	}
	s.Src, s.Dst = cat.anyFor(s.Src, s.Dst), cat.anyFor(s.Dst, s.Src)
	// Best practice: a rule says why it exists and logs its sessions.
	if r.Description == "" {
		r.Description = r.Name + "-By-Firemon"
	}
	if !intent.NoLog {
		r.Log = firemon.Logging{Start: true, End: true, Forward: intent.LogSetting}
	}
	p.setRuleOperands(&r, s, intent, cat)
	r.ID = p.ruleID(r.Name, index)
	add := AddRule{Rule: r}
	if n.firstDenyRule != nil {
		add.Before = n.firstDenyRule.ID()
	}
	return add
}

func (p *Planner) applicationDefault(in Intent, service traffic.ServiceSet) bool {
	if !p.fw.Semantics().PortServicesOnly || len(in.Applications) != 1 || service.IsAny() || portProtocols.ContainsSet(service) {
		return false
	}
	ports, ok := p.fw.ApplicationPorts(in.Applications[0])
	_, group := p.fw.ApplicationGroupMembers(in.Applications[0])
	return ok && !group && ports.Equal(service) && (in.Service.IsAny() || in.Service.IsEmpty() || in.Service.Equal(ports))
}

func (p *Planner) setRuleOperands(r *firemon.SecurityRuleSpec, s traffic.Space, in Intent, cat *catalog) {
	for _, name := range cat.groupAddresses(cat.addressNames(s.Src), s.Src, p.naming.Group(r.Name, FieldSource)) {
		r.Source = append(r.Source, firemon.NamedAddress(name))
	}
	for _, name := range cat.groupAddresses(cat.addressNames(s.Dst), s.Dst, p.naming.Group(r.Name, FieldDestination)) {
		r.Destination = append(r.Destination, firemon.NamedAddress(name))
	}
	if p.applicationDefault(in, s.Service) {
		r.DefaultPorts = true
		return
	}
	r.Services = cat.groupServices(cat.serviceNames(s.Service), s.Service, p.naming.Group(r.Name, FieldService))
}

// ruleID assigns a numeric ID above every existing rule and rule group on
// vendors with device-numbered rules, and the rule name elsewhere.
func (p *Planner) ruleID(name string, index int) string {
	if !p.fw.Semantics().NumericRuleIDs {
		return name
	}
	highest := 0
	for _, r := range p.fw.Rules() {
		if n, err := strconv.Atoi(r.ID()); err == nil && n > highest {
			highest = n
		}
	}
	for _, g := range p.fw.RuleGroups() {
		if n, err := strconv.Atoi(g.ID); err == nil && n > highest {
			highest = n
		}
	}
	return strconv.Itoa(highest + 1 + index)
}

// boundingBox returns the smallest space containing every space of r.
func natIDs(refs []query.NATRef) string {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.String()
	}
	return strings.Join(ids, ",")
}

// untilSchedule is the one-time schedule from now to until, named after
// its end so that requests ending the same day share it.
func untilSchedule(now, until time.Time) firemon.Schedule {
	return firemon.Schedule{
		Name:        "Until-" + until.Format("20060102-1504"),
		Description: "firemon: temporary access until " + until.Format("2006-01-02 15:04"),
		Windows:     []firemon.TimeWindow{{Start: now.Truncate(time.Minute), End: until}},
	}
}

// scheduleNamed returns the schedule of the configuration with name.
func (p *Planner) scheduleNamed(name string) (firemon.Schedule, bool) {
	for _, s := range p.fw.Config().Schedules {
		if s.Name == name {
			return s, true
		}
	}
	return firemon.Schedule{}, false
}
