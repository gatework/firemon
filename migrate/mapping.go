package migrate

import (
	"errors"
	"fmt"
	"strings"
)

// Mapping names source items on the target. Names missing from a map are
// kept as they are (sanitized for the target); interfaces kept that way
// are reported, since port names rarely match between devices.
type Mapping struct {
	Zones          map[string]string `json:"zones,omitempty" yaml:"zones,omitempty"`
	Interfaces     map[string]string `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	VirtualRouters map[string]string `json:"virtual_routers,omitempty" yaml:"virtual_routers,omitempty"`
	// Services maps predefined source service names to target ones, for
	// example HTTP to service-http.
	Services map[string]string `json:"services,omitempty" yaml:"services,omitempty"`
	// Applications maps source application names to target ones; a rule
	// with an unmapped application is carried over disabled.
	Applications map[string]string `json:"applications,omitempty" yaml:"applications,omitempty"`
}

// ErrInvalidMapping identifies an explicitly unnamed source or target.
var ErrInvalidMapping = errors.New("migrate: invalid mapping")

// Validate rejects blank names. Omitting a mapping leaves its target for
// review, whereas an explicit entry asserts the operator chose a target.
func (m Mapping) Validate() error {
	for _, group := range []struct {
		name    string
		entries map[string]string
	}{
		{"zones", m.Zones}, {"interfaces", m.Interfaces}, {"virtual_routers", m.VirtualRouters}, {"services", m.Services}, {"applications", m.Applications},
	} {
		for src, dst := range group.entries {
			if strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
				return fmt.Errorf("%w: %s requires non-blank source and target names", ErrInvalidMapping, group.name)
			}
		}
	}
	return nil
}
