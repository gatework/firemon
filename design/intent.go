package design

import (
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Intent is the access to permit.
type Intent struct {
	Src     traffic.AddressSet `json:"src"`
	Dst     traffic.AddressSet `json:"dst"`
	Service traffic.ServiceSet `json:"service"`
	// FromZone, ToZone and VirtualRouter steer path discovery as in
	// query.Request.
	FromZone      string `json:"from_zone,omitempty"`
	ToZone        string `json:"to_zone,omitempty"`
	VirtualRouter string `json:"virtual_router,omitempty"`
	// IngressInterface pins a downstream change to the data-plane arrival of the trace.
	IngressInterface string `json:"ingress_interface,omitempty"`
	// Name names new rules; Description is copied to them.
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	// Schedule names an existing schedule to attach to new rules.
	Schedule string `json:"schedule,omitempty"`
	// Override places new rules above specific deny rules that block the
	// intent instead of reporting them as conflicts.
	Override bool `json:"override,omitempty"`
	// OverrideNAT publishes a new NAT rule in front of one that already
	// publishes the same public address and port to another server. It is
	// separate from Override: taking an address over is never implied.
	OverrideNAT bool `json:"override_nat,omitempty"`
	// NAT asks for a translation with the access; nil plans access only.
	NAT *NATIntent `json:"nat,omitempty"`
	// NoLog leaves new rules without logging; by default they log the
	// session at start and end.
	NoLog bool `json:"no_log,omitempty"`
	// LogSetting names the log forwarding profile of new rules (PAN-OS).
	LogSetting string `json:"log_setting,omitempty"`
	// Until makes the access temporary: new rules stop matching at that
	// instant, through the rule's validity window where the vendor has one
	// (Capabilities.RuleWindows), else through a schedule the plan creates.
	Until time.Time `json:"until,omitzero"`
	// Strict selects query behaviour for Request. A plan always requires
	// strict proof independently of the settings for an exploratory query.
	Strict        bool     `json:"strict,omitempty"`
	Users         []string `json:"users,omitempty"`
	URLCategories []string `json:"url_categories,omitempty"`
	Applications  []string `json:"applications,omitempty"`
	DstDomains    []string `json:"dst_domains,omitempty"`
}

// Scope returns the traffic whose behaviour this change may alter.
func (i Intent) Scope() firemon.Scope {
	return firemon.Scope{
		Src: i.Src, Dst: i.Dst, Service: i.Service, FromZone: i.FromZone, ToZone: i.ToZone, VirtualRouter: i.VirtualRouter, IngressInterface: i.IngressInterface,
		Users: i.Users, URLCategories: i.URLCategories, Applications: i.Applications, DstDomains: i.DstDomains,
	}
}

// ForScope builds an access intent without discarding operator-supplied selectors.
func ForScope(s firemon.Scope) Intent {
	return Intent{Src: s.Src, Dst: s.Dst, Service: s.Service, FromZone: s.FromZone, ToZone: s.ToZone,
		VirtualRouter: s.VirtualRouter, IngressInterface: s.IngressInterface, Users: s.Users, URLCategories: s.URLCategories, Applications: s.Applications, DstDomains: s.DstDomains}
}

// Request is the corresponding policy query at the given instant.
func (i Intent) Request(at time.Time) query.Request {
	r := query.ForScope(i.Scope())
	r.At, r.Strict = at, i.Strict
	return r
}

// WithTarget selects one arm of a service union without changing approval settings.
func (i Intent) WithTarget(t firemon.ServiceTarget) Intent {
	s := i.Scope().WithTarget(t)
	i.Service, i.Applications = s.Service, s.Applications
	return i
}

// proofRequest keeps unknown rule conditions in play when certifying a change.
func (i Intent) proofRequest(at time.Time) query.Request {
	r := i.Request(at)
	r.Strict = true
	return r
}

// Options configures a Planner. The zero value uses DefaultNaming,
// time.Now and groups of DefaultGroupThreshold objects.
type Options struct {
	Naming Naming
	Now    func() time.Time
	// GroupThreshold is the number of objects in one field of a new or
	// extended rule from which they are aggregated into a group; negative
	// disables grouping.
	GroupThreshold int
	// Capabilities are what the vendor's rules express; block rules log
	// denied packets where LogDeny says so.
	Capabilities firemon.Capabilities
}

// DefaultGroupThreshold aggregates three or more objects into a group.
const DefaultGroupThreshold = 3
