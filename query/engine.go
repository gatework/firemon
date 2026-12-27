package query

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Engine evaluates requests against one firewall. It is immutable and safe
// for concurrent use.
type Engine struct {
	fw        *firemon.Firewall
	rules     []*firemon.SecurityRule
	now       func() time.Time
	max       int
	maxPaths  int
	schedules ScheduleMode
	activity  func(*firemon.SecurityRule) Activity
	deviceDNS []dnsObservation
	dnsView   *atomic.Pointer[dnsView]
	activeDNS map[string]dnsObservation
	bridges   bool // some zone forwards at layer 2
	pre       []natEntry
	gaps      []firemon.Diagnostic
	// appPorts bounds application-default rules whose applications all
	// have known standard ports.
	appPorts map[*firemon.SecurityRule]traffic.ServiceSet
	// appRules require application identity, even with an unrestricted
	// application list when the service is application-default.
	appRules []*firemon.SecurityRule
	// unknownApps marks application rules naming an application neither
	// the book nor a group knows: on unidentified ports they may match.
	unknownApps map[*firemon.SecurityRule]bool
	// urlRules reports rules by URL category, which identification
	// settles for traffic that is not web.
	urlRules bool
}

// New returns an engine for fw.
func New(fw *firemon.Firewall, opts Options) *Engine {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	e := &Engine{
		fw: fw, rules: fw.Rules(), now: now, deviceDNS: observations(opts.DeviceDNS),
		max: positiveOr(opts.MaxSpaces, DefaultMaxSpaces), maxPaths: positiveOr(opts.MaxPaths, DefaultMaxPaths),
		schedules: opts.Schedules, activity: opts.Activity, bridges: fw.Bridges(), gaps: fw.EvaluationGaps(),
	}
	if len(e.deviceDNS) > 0 && fw.Semantics().DeviceResolvedFQDN {
		e.dnsView = new(atomic.Pointer[dnsView])
	}
	e.pre = e.preEntries()
	e.appPorts = applicationPorts(fw, e.rules)
	for _, r := range e.rules {
		if r.Ignored() {
			continue
		}
		apps := r.Applications()
		if len(apps) > 0 || r.DefaultPorts() {
			e.appRules = append(e.appRules, r)
		}
		e.urlRules = e.urlRules || len(firemon.ConditionValues(r.Spec().Conditions, firemon.ConditionURLCategory)) > 0
		for _, a := range apps {
			if !fw.KnowsApplication(a) {
				if e.unknownApps == nil {
					e.unknownApps = map[*firemon.SecurityRule]bool{}
				}
				e.unknownApps[r] = true
			}
		}
	}
	return e
}

// applicationPorts collects the port bound explicitly requested by each
// application-default rule. An incomplete port book cannot bound the rule.
func applicationPorts(fw *firemon.Firewall, rules []*firemon.SecurityRule) map[*firemon.SecurityRule]traffic.ServiceSet {
	out := map[*firemon.SecurityRule]traffic.ServiceSet{}
	for _, r := range rules {
		apps := r.Applications()
		if !r.DefaultPorts() || len(apps) == 0 {
			continue
		}
		if ports, exact := fw.RuleServices(r, apps); exact {
			out[r] = ports
		}
	}
	return out
}

// positiveOr returns v, or def when v is not positive.
func positiveOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Firewall returns the evaluated firewall.
func (e *Engine) Firewall() *firemon.Firewall { return e.fw }

// At fixes the default time for all lookups on a read-only view of the
// engine. A zero instant samples the original clock once.
func (e *Engine) At(at time.Time) *Engine {
	if at.IsZero() {
		at = e.now()
	}
	fixed := *e
	fixed.now = func() time.Time { return at }
	return &fixed
}

// Query evaluates req. It fails only for an empty request or an unknown
// virtual router; everything the engine cannot decide is reported in the
// result as unknown.
func (e *Engine) Query(req Request) (*Result, error) {
	return e.QueryContext(context.Background(), req)
}

// QueryContext evaluates req with cancellation during path and policy evaluation.
func (e *Engine) QueryContext(ctx context.Context, req Request) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.empty() {
		return nil, ErrEmptyRequest
	}
	ctx = WithWorkBudget(ctx, 0)
	if !TakeWork(ctx, 1) {
		return &Result{Request: req, Verdict: VerdictIndeterminate, Incomplete: true}, nil
	}
	if len(e.gaps) > 0 {
		return &Result{Request: req, Verdict: VerdictIndeterminate, ConfigurationGaps: slices.Clone(e.gaps)}, nil
	}
	at := req.At
	if at.IsZero() {
		at = e.now()
	}
	e = e.atDNS(at)
	if err := e.resolveIngress(&req); err != nil {
		return nil, err
	}
	res := &Result{Request: req}
	for _, name := range []string{req.FromZone, req.ToZone} {
		if _, ok := e.fw.Zone(name); name != "" && !ok && !slices.Contains(res.UnknownZones, name) {
			res.UnknownZones = append(res.UnknownZones, name)
		}
	}
	if len(res.UnknownZones) > 0 {
		res.Verdict = VerdictIndeterminate
		return res, nil
	}
	defaultVR := e.fw.Semantics().DefaultVirtualRouter
	vr := cmp.Or(req.VirtualRouter, defaultVR)
	table, ok := e.fw.RoutingTable(vr)
	if !ok {
		from, _ := e.fw.Zone(req.FromZone)
		to, _ := e.fw.Zone(req.ToZone)
		// Inventory assigns the device default VR to a virtual-wire pair
		// even on a firewall with no routing table. Both zones establish
		// the layer-2 path without a route.
		bridged := vr == defaultVR && from.Mode == firemon.ZoneModeLayer2 && to.Mode == firemon.ZoneModeLayer2
		if req.FromZone == "" || req.ToZone == "" || (req.VirtualRouter != "" && !bridged) {
			return nil, fmt.Errorf("query: unknown virtual router %q", vr)
		}
	}
	search := &search{Engine: e}
	search.discoverTargets(ctx, res, table)
	res.Discarded = search.discarded
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// On a bridging firewall routing cannot tell whether an address sits on
	// a layer-2 segment: zones are needed. Unplaced is the narrower case
	// routing does not place at all, an end without a route or a path
	// whose zone is unknown; the rest is routed at layer 3, and only
	// possibly bridged.
	res.ZonesNeeded = (req.FromZone == "" || req.ToZone == "") && e.bridges
	res.Unplaced = res.ZonesNeeded &&
		(!res.Unrouted.IsEmpty() || len(res.UnlocatedDomains) > 0 || slices.ContainsFunc(res.Paths, func(p Path) bool { return p.From == "" || p.To == "" }))
	for i := range res.Paths {
		res.Paths[i].users, res.Paths[i].urlCategories, res.Paths[i].strict = req.Users, req.URLCategories, req.Strict
	}
	// Paths are independent: each evaluation writes only its own path.
	Each(len(res.Paths), func(i int) { e.evaluate(ctx, &res.Paths[i], at) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	search.reconcile(ctx, res.Paths)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res.finish(WorkExhausted(ctx))
	return res, nil
}

func (res *Result) finish(workExhausted bool) {
	outcomes := map[Outcome]bool{}
	for i := range res.Paths {
		p := &res.Paths[i]
		if workExhausted {
			// A shared limit can stop any worker or interrupt reconciliation.
			// Keep the discovered path but publish no race-dependent decisions.
			p.Incomplete, p.Verdict = true, VerdictIndeterminate
			p.AppPorts, p.AppDecisive = nil, false
			p.DeviceDNS, p.DNSExclusions = nil, nil
			p.Decisions = []Decision{{Outcome: OutcomeUnknown, Space: traffic.NewRegion(p.Policy)}}
		}
		res.Incomplete = res.Incomplete || p.Incomplete
		for _, d := range p.Decisions {
			outcomes[d.Outcome] = true
		}
	}
	res.Incomplete = res.Incomplete || workExhausted
	if res.Incomplete || len(res.UnlocatedDomains) > 0 || len(res.UnresolvedApplications) > 0 {
		outcomes[OutcomeUnknown] = true
	}
	if !res.Unrouted.IsEmpty() {
		outcomes[OutcomeDefault] = true
	}
	res.Verdict = verdictOf(outcomes)
}

// QueryFromInterface evaluates a request arriving on a known data-plane
// interface, including policy routes bound specifically to that interface.
func (e *Engine) QueryFromInterface(req Request, name string) (*Result, error) {
	req.IngressInterface = name
	return e.Query(req)
}

// Evaluate runs ordered first-match on a policy space between two zones
// without path discovery. A zero time uses the engine clock, as in Query.
func (e *Engine) Evaluate(from, to string, policy traffic.Space, at time.Time) Path {
	return e.EvaluateContext(context.Background(), from, to, policy, at)
}

// EvaluateContext evaluates a known zone pair with cancellation. When canceled,
// the result is incomplete.
func (e *Engine) EvaluateContext(ctx context.Context, from, to string, policy traffic.Space, at time.Time) Path {
	return e.evaluatePolicy(ctx, Path{From: from, To: to, Original: policy, Policy: policy}, at)
}

// EvaluateApplication evaluates policy-space packets of a named application.
// An empty application keeps all application matches possible. Unspecified
// criteria remain possible during proofs of a block. Groups need separate
// paths for their members. Use Query for groups.
func (e *Engine) EvaluateApplication(from, to string, policy traffic.Space, application string, at time.Time) Path {
	return e.EvaluateApplicationContext(context.Background(), from, to, policy, application, at)
}

// EvaluateApplicationContext evaluates a named application's policy space with cancellation.
func (e *Engine) EvaluateApplicationContext(ctx context.Context, from, to string, policy traffic.Space, application string, at time.Time) Path {
	p := Path{From: from, To: to, Original: policy, Policy: policy, Application: application, strict: true}
	if _, group := e.fw.ApplicationGroupMembers(application); group {
		p.Incomplete, p.Verdict = true, VerdictIndeterminate
		p.Decisions = []Decision{{Outcome: OutcomeUnknown, Space: traffic.NewRegion(policy)}}
		return p
	}
	return e.evaluatePolicy(ctx, p, at)
}

func (e *Engine) evaluatePolicy(ctx context.Context, p Path, at time.Time) Path {
	if at.IsZero() {
		at = e.now()
	}
	e.atDNS(at).evaluate(ctx, &p, at)
	if ctx.Err() != nil {
		p.Incomplete, p.Verdict = true, VerdictIndeterminate
	}
	return p
}

func (e *Engine) resolveIngress(req *Request) error {
	if req.IngressInterface != "" {
		i, ok := e.fw.Interface(req.IngressInterface)
		if !ok || i.Management || i.Zone == "" {
			return fmt.Errorf("query: no data-plane zone for interface %q", req.IngressInterface)
		}
		vr := cmp.Or(i.VirtualRouter, e.fw.Semantics().DefaultVirtualRouter)
		if req.FromZone != "" && req.FromZone != i.Zone || req.VirtualRouter != "" && req.VirtualRouter != vr {
			return fmt.Errorf("query: interface %q conflicts with the requested zone or virtual router", i.Name)
		}
		req.FromZone, req.VirtualRouter = i.Zone, vr
	}
	return nil
}
