package planfile

import (
	"bytes"
	"encoding/json"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/v2/device"
)

// Binding identifies the acquisition and inventory context of a reviewed physical target.
type Binding struct {
	Target           device.Device       `json:"target"`
	Environment      string              `json:"environment,omitempty"`
	Snapshot         string              `json:"snapshot,omitempty"`
	SSHPort          int                 `json:"port"`
	TimeZoneFallback bool                `json:"time_zone_fallback,omitempty"`
	TimeZone         string              `json:"timezone"`
	ServiceOverrides firemon.ServiceBook `json:"service_overrides,omitempty"`
}

// Validate matches the inventory endpoint to the physical device in the envelope.
func (b Binding) Validate(target device.Device) error {
	if b.Target.Validate() != nil || b.Target.Mgmt != target.Mgmt || b.Target.Platform != target.Platform ||
		b.SSHPort < 1 || b.SSHPort > 65535 || b.TimeZone == "" || (b.Snapshot != "" && b.Environment == "") {
		return ErrReview
	}
	return nil
}

// Equal compares canonical source settings, including the full inventory identity.
func (b Binding) Equal(other Binding) bool {
	left, e1 := json.Marshal(b)
	right, e2 := json.Marshal(other)
	return e1 == nil && e2 == nil && bytes.Equal(left, right)
}

// CheckTarget preserves the inventory identity used for authorization.
// Portable reviews without a source allow a local inventory alias.
func (d *Document) CheckTarget(target device.Device) error {
	if err := d.CheckModel(); err != nil {
		return err
	}
	target = target.Normalize()
	if target.Mgmt != d.Target().Mgmt.Unmap() || target.Platform != d.Target().Platform {
		return ErrReview
	}
	if b := d.recipe.Binding; b != nil {
		want := Binding{Target: b.Target.Normalize()}
		if !want.Equal(Binding{Target: target}) {
			return ErrReview
		}
	}
	if s := d.recipe.Source; s.Environment != "" && (s.Member != target.ID || s.View != target.Labels["view"]) {
		return ErrReview
	}
	return nil
}

// RequiredPublication names the query sources that an execution must
// invalidate and refresh. A bound environment manages its own snapshots.
func (d *Document) RequiredPublication() (snapshot, environment string) {
	s := d.ObservationSource()
	return s.Snapshot, s.Environment
}

// Source returns the authenticated inventory binding of an environment-issued plan.
// Earlier portable approvals contain only the physical target.
func (d *Document) Source() (Binding, bool) {
	if d.recipe.Binding == nil {
		return Binding{}, false
	}
	b := *d.recipe.Binding
	b.Target = b.Target.Clone()
	b.ServiceOverrides = firemon.ServiceBook(nil).With(b.ServiceOverrides)
	return b, true
}
