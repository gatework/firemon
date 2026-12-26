package firemon

import "github.com/gatework/firemon/traffic"

// Scope identifies the traffic an operator asks about, before routing or
// translation. Named selectors narrow the request even when its port set is any.
type Scope struct {
	Src, Dst         traffic.AddressSet
	Service          traffic.ServiceSet
	FromZone         string
	ToZone           string
	VirtualRouter    string
	IngressInterface string
	DstDomains       []string
	Applications     []string
	Users            []string
	URLCategories    []string
}

// ServiceTarget is one service optionally constrained by an application.
// Targets form a union. An application with AnyService uses its default ports.
type ServiceTarget struct {
	Service     traffic.ServiceSet `json:"service"`
	Application string             `json:"application,omitempty"`
}

// WithTarget replaces both selectors, so a port-only target never inherits an application.
func (s Scope) WithTarget(t ServiceTarget) Scope {
	s.Service, s.Applications = t.Service, nil
	if t.Application != "" {
		s.Applications = []string{t.Application}
	}
	return s
}
