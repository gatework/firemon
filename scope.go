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
