package query

import (
	"net/netip"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Verdict summarizes how the firewall treats a request.
type Verdict uint8

// Verdicts.
const (
	VerdictUnset Verdict = iota
	// VerdictAllowed means every packet of the request is permitted.
	VerdictAllowed
	// VerdictDenied means every packet is denied.
	VerdictDenied
	// VerdictPartial means some packets are permitted and others denied.
	VerdictPartial
	// VerdictIndeterminate means at least one packet's fate depends on
	// something that cannot be evaluated offline.
	VerdictIndeterminate
)

// String returns the verdict name.
func (v Verdict) String() string {
	switch v {
	case VerdictUnset:
		return "unset"
	case VerdictAllowed:
		return "allowed"
	case VerdictDenied:
		return "denied"
	case VerdictPartial:
		return "partial"
	case VerdictIndeterminate:
		return "indeterminate"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (v Verdict) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// Outcome classifies one decided piece of a path.
type Outcome uint8

// Outcomes.
const (
	OutcomeUnset Outcome = iota
	// OutcomePermit means a permit rule or a permitting default matched.
	OutcomePermit
	// OutcomeDeny means a deny rule matched.
	OutcomeDeny
	// OutcomeDefault means no rule matched and the default action denied.
	OutcomeDefault
	// OutcomeUnknown means an undecidable rule might have matched first,
	// or the zones or budget did not allow a decision.
	OutcomeUnknown
)

// String returns the outcome name.
func (o Outcome) String() string {
	switch o {
	case OutcomeUnset:
		return "unset"
	case OutcomePermit:
		return "permit"
	case OutcomeDeny:
		return "deny"
	case OutcomeDefault:
		return "default-deny"
	case OutcomeUnknown:
		return "unknown"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (o Outcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// Decision is the part of a path one rule, or the default action, decides.
// Spaces are in policy terms: the addresses the rules match.
type Decision struct {
	// Rule is nil for the default action.
	Rule    *firemon.SecurityRule
	Outcome Outcome
	Space   traffic.Region
	// Possible lists undecidable rules that might have matched this space
	// before Rule did.
	Possible []*firemon.SecurityRule
	// Assumed lists the rules taken not to match this space because a
	// criterion the request did not give (user, URL category) is unknown:
	// the premises of the decision. Conditional returns those that would
	// change it.
	Assumed []*firemon.SecurityRule
	// FallbackOutcome is the outcome Rule (or the default action) gives. It equals
	// Outcome unless a possible rule with a different action makes the
	// outcome unknown.
	FallbackOutcome Outcome
	// PathConflict marks packets with different fates on alternative paths.
	PathConflict bool
}

// NATHit records a NAT rule applied on a path.
type NATHit struct {
	Rule   *firemon.NATRule       // nil for static NAT
	Static *firemon.StaticMapping // nil for dynamic NAT
	// Side identifies the source or destination NAT table entry.
	Side firemon.NATKind
	// Translated is the rewritten address set.
	Translated traffic.AddressSet
	// RuleNumber is the one-based ordinal in the native NAT table. NAT is
	// first-match in order, like security rules.
	RuleNumber int
	// Space is the traffic this rule translates or exempts on the path.
	Space traffic.Region
}

// Path is the part of a request that crosses the firewall between one
// pair of zones with the same NAT treatment.
type Path struct {
	From    string
	To      string
	Ingress string
	Egress  string
	// VirtualRouter is the routing context of the ingress interface, and
	// EgressVirtualRouter that of the egress interface; they differ when
	// the traffic crosses between virtual routers. Empty when unknown, as
	// for zone-pair evaluations without path discovery.
	VirtualRouter       string
	EgressVirtualRouter string
	// RoutedEgress indicates an egress selected by a non-connected route
	// or policy-based forwarding, including same-interface routing.
	RoutedEgress bool
	// IngressPrefixLen and EgressPrefixLen are the shortest prefix lengths
	// of the routes that reach the sources and the destinations on this
	// path; 0 means a default route, -1 that a zone was given instead.
	IngressPrefixLen int
	EgressPrefixLen  int
	// Original is the requested traffic on this path before NAT.
	Original traffic.Space
	// Policy is the same traffic as the security rules see it.
	Policy traffic.Space
	// Translated is the traffic after destination NAT (addresses and
	// port); Leaving adds source NAT.
	Translated traffic.Space
	// DestinationNAT and SourceNAT are the translations applied, if any.
	DestinationNAT *NATHit
	SourceNAT      []NATHit
	// Exemptions records first matches that keep the packet unchanged.
	Exemptions []NATHit
	// Domain and Application name the target of this path when the request
	// asked by domain or by application; DomainResolved reports that the
	// domain's addresses were known.
	Domain         string
	DomainResolved bool
	// DeviceDNS records the relevant observed answers, including those
	// ruling out an earlier security rule. Presence alone is not a match.
	DeviceDNS     []firemon.DeviceDNSRecord
	DNSExclusions []DNSExclusion
	Application   string
	// AppFamily are the applications matched against rules: those sharing
	// the standard ports of an inferred target, or the individual group
	// member when Application names a requested group.
	AppFamily []string
	guesses   []firemon.AppGuess
	// AppInferred reports that the application was inferred from the
	// standard ports of the service, a premise of the result.
	AppInferred bool
	// AppUnidentified reports traffic on ports no application of the book
	// uses: rules restricted to applications do not match it.
	AppUnidentified bool
	// AppDecisive reports that an inferred application affected a rule
	// reaching undecided traffic, including non-web URL exclusions.
	AppDecisive bool
	// Conditions hold for this path to be taken, when policy routes that
	// cannot be decided offline split the traffic.
	Conditions []Condition
	// PolicyForwarded reports that policy forwarding selected the final
	// egress, even when multiple rules made the same choice.
	PolicyForwarded bool
	// PolicyRoute names the selecting rule when its identity is known.
	PolicyRoute string
	// BypassPolicyRoute stopped policy routing in favor of ordinary routing.
	BypassPolicyRoute string
	natExit           *hop // policy-forwarded exit used during pre-NAT rule selection
	// PolicyNextHop is the directly reachable gateway selected by that entry.
	PolicyNextHop netip.Addr
	// NATUncertain names NAT rules that may apply to this path but cannot
	// be decided (unknown zones or unresolvable objects); the path's
	// decisions are then unknown.
	NATUncertain []NATRef
	// pendingSource holds post-DNAT packet bounds until path discovery splits them.
	pendingSource []NATHit
	// NATSkipped names disabled NAT rules that would otherwise have matched
	// before the one that applied.
	NATSkipped []NATRef
	// AppPorts lists application-default rules whose port bound excluded
	// some of this request.
	AppPorts []AppPorts
	// users and urlCategories are the request criteria rules by user and
	// URL category are matched against.
	users, urlCategories []string
	strict               bool
	offSchedule          []*firemon.SecurityRule // assumptions caused by actual inactivity
	Decisions            []Decision
	Verdict              Verdict
	// Incomplete reports that the evaluation budget was exhausted.
	Incomplete bool
}

// Leaving bounds the traffic as it leaves the firewall. Translations maps
// the exact source, destination and service combinations between devices.
// The empty set signals that NAT could not establish an outgoing tuple.
func (p *Path) Leaving() traffic.Space {
	if len(p.NATUncertain) != 0 {
		return traffic.Space{}
	}
	unchanged := traffic.NewRegion(p.Original)
	var out traffic.Region
	for _, t := range p.Translations() {
		unchanged = unchanged.Subtract(t.Original)
		out = out.Add(t.Translated)
	}
	return out.Union(unchanged).Bounds()
}

// NATChanges reports whether NAT on the path rewrites addresses or ports.
func (p *Path) NATChanges() bool {
	return len(p.Translations()) > 0
}

// Region returns the policy-space region with the given outcome.
func (p *Path) Region(o Outcome) traffic.Region {
	var spaces []traffic.Space
	for _, d := range p.Decisions {
		if d.Outcome == o {
			spaces = append(spaces, d.Space.Spaces()...)
		}
	}
	// Decisions are pieces of one partition of the path: disjoint.
	return traffic.DisjointRegion(spaces...)
}

// Discard records the packets a policy route discards before security
// policy. Translated reflects any translation that preceded policy routing.
type Discard struct {
	PolicyRoute       string        `json:"policy_route"`
	Original          traffic.Space `json:"original"`
	Translated        traffic.Space `json:"translated"`
	Domain            string        `json:"domain,omitempty"`
	Application       string        `json:"application,omitempty"`
	ApplicationMember string        `json:"application_member,omitempty"`
	DomainResolved    bool          `json:"domain_resolved,omitempty"`
	Ingress           string        `json:"ingress,omitempty"`
	VirtualRouter     string        `json:"virtual_router,omitempty"`
	Conditions        []Condition   `json:"conditions,omitempty"`
}

// Result is the evaluation of one request.
type Result struct {
	// ConfigurationGaps identify a view without a complete policy or forwarding model.
	ConfigurationGaps []firemon.Diagnostic
	// UnknownZones lists requested zones absent from this configuration.
	UnknownZones []string
	Request      Request
	Paths        []Path
	// Discarded retains policy routing evidence for explicit drops.
	Discarded []Discard
	// Unrouted covers original packet destinations with no forwarding
	// path, including policy route discards.
	Unrouted traffic.AddressSet
	// UnresolvedApplications names group targets with uncertain membership.
	UnresolvedApplications []string
	// UnlocatedDomains lists names with no path and no unrouted address
	// to report, for example an unresolved name without a default route.
	UnlocatedDomains []string
	Verdict          Verdict
	// Incomplete reports that the path or evaluation budget was exhausted;
	// the verdict then covers only the evaluated part.
	Incomplete bool
	// ZonesNeeded reports that the firewall bridges traffic through
	// layer-2 zones, which routing cannot locate: the request should name
	// its zones.
	ZonesNeeded bool
	// Unplaced reports, when zones are needed, traffic routing does not
	// place at all: without it the request was routed at layer 3 and the
	// zones only tell whether a bridge may carry it instead.
	Unplaced bool
}

// verdictOf combines outcomes into a verdict.
func verdictOf(outcomes map[Outcome]bool) Verdict {
	switch {
	case outcomes[OutcomeUnknown]:
		return VerdictIndeterminate
	case outcomes[OutcomePermit] && (outcomes[OutcomeDeny] || outcomes[OutcomeDefault]):
		return VerdictPartial
	case outcomes[OutcomePermit]:
		return VerdictAllowed
	case outcomes[OutcomeDeny] || outcomes[OutcomeDefault]:
		return VerdictDenied
	default:
		return VerdictUnset
	}
}

// Condition is an assumption a path depends on: that a policy route whose
// criteria cannot be decided offline (user groups, unresolved domains)
// matches, or does not.
type Condition struct {
	PolicyRoute string `json:"policy_route"`
	Matches     bool   `json:"matches"`
}

func (c Condition) String() string {
	if c.Matches {
		return "policy route " + c.PolicyRoute + " matches"
	}
	return "policy route " + c.PolicyRoute + " does not match"
}

// AppPorts records a rule whose service is application-default.
type AppPorts struct {
	Rule *firemon.SecurityRule
	// Ports are the standard ports of the rule's applications.
	Ports traffic.ServiceSet
}

// NATRef names a NAT rule or a static mapping.
type NATRef struct {
	Rule   *firemon.NATRule
	Static *firemon.StaticMapping
}

// ID returns the device identifier of the rule or mapping.
func (r NATRef) ID() string {
	if r.Rule != nil {
		return r.Rule.Spec().ID
	}
	if r.Static != nil {
		return r.Static.Spec().ID
	}
	return ""
}

// String writes "nat ID" or "static nat ID".
func (r NATRef) String() string {
	if r.Static != nil {
		return "static nat " + r.ID()
	}
	return "nat " + r.ID()
}

// MarshalText implements encoding.TextMarshaler.
func (r NATRef) MarshalText() ([]byte, error) { return []byte(r.String()), nil }
