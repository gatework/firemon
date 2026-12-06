package planfile

import (
	"bytes"
	"encoding/json"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/device"
)

// Binding identifies the acquisition and inventory context of a reviewed physical target.
type Binding struct {
	Target           device.Device       `json:"target"`
	Environment      string              `json:"environment,omitempty"`
	Snapshot         string              `json:"snapshot,omitempty"`
	SSHPort          int                 `json:"port"`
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
