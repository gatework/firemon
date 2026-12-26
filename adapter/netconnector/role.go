package netconnector

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/archive"
)

type roleSource interface {
	commandSource
	Prompt() string
	State() driver.LoginState
}

var _ roleSource = (*connector.Session)(nil)

// DNSCapture is optional, session-local evidence. Its text is never mixed
// into the running configuration, logs or the configuration fingerprint.
type DNSCapture struct {
	Text     string
	Started  time.Time
	Received time.Time
	Err      error
}

func (d *DNSCapture) read(ctx context.Context, s commandSource, v firemon.Vendor) {
	if d == nil {
		return
	}
	*d = DNSCapture{}
	p, err := platform.For(v, platform.Options{})
	if err != nil || p.DeviceDNS == nil || p.DeviceDNS.Command == "" {
		d.Err = ErrUnsupportedVendor
		return
	}
	d.Started = time.Now().UTC()
	d.Text, d.Err = s.Show(ctx, p.DeviceDNS.Command)
	d.Received = time.Now().UTC()
}

// ReadWithRole reads a configuration and its HA role on one managed device
// session. An unsuccessful role probe leaves the role unknown.
func (c *RoleConfigurations) ReadWithRole(ctx context.Context, d device.Device, command string, interpret func(string, string) firemon.HARole) (archive.Observation, firemon.HARole, time.Time, error) {
	return c.ReadWithEvidence(ctx, d, command, interpret, nil)
}

// ReadWithEvidence also captures the device's read-only FQDN table if dns is non-nil.
func (c *RoleConfigurations) ReadWithEvidence(ctx context.Context, d device.Device, command string, interpret func(string, string) firemon.HARole, dns *DNSCapture) (archive.Observation, firemon.HARole, time.Time, error) {
	v, supported := FirewallVendor(d.Platform)
	if !supported {
		return archive.Observation{}, firemon.HARoleUnknown, time.Time{}, ErrUnsupportedVendor
	}
	var role roleObservation
	obs, err := c.source.ReadAnnotated(ctx, d, func(ctx context.Context, session ops.Session, text string) (string, error) {
		s, ok := session.(roleSource)
		if !ok {
			return "", failure.New(failure.CodeUnsupported, "netconnector: read HA role").Because("role_source_unavailable")
		}
		text, err := annotateVersion(ctx, s, v, text)
		if err == nil {
			role = observeRole(ctx, s, command, interpret)
			dns.read(ctx, s, v)
		}
		return text, err
	})
	if obs.Text == "" {
		return obs, firemon.HARoleUnknown, time.Time{}, errors.Join(err, role.err)
	}
	return obs, role.role, role.at, errors.Join(err, ctx.Err())
}

type roleObservation struct {
	role firemon.HARole
	at   time.Time
	err  error
}

func observeRole(ctx context.Context, s roleSource, command string, interpret func(string, string) firemon.HARole) roleObservation {
	if err := ctx.Err(); err != nil {
		return roleObservation{err: err}
	}
	if interpret == nil {
		state := s.State()
		if state.Writable && state.Role != "" {
			return roleObservation{role: firemon.HARoleActive, at: time.Now().UTC()}
		}
		return roleObservation{}
	}
	prompt := s.Prompt()
	role := interpret(prompt, "")
	if role == firemon.HARoleUnknown && command != "" {
		out, err := s.Show(ctx, command)
		if err != nil {
			return roleObservation{err: err}
		}
		role = interpret(s.Prompt(), out)
	}
	// A later prompt cannot undo a loss of write permission on this session.
	if role == firemon.HARoleActive && !s.State().Writable {
		return roleObservation{}
	}
	if role == firemon.HARoleActive || role == firemon.HARoleStandby {
		return roleObservation{role: role, at: time.Now().UTC()}
	}
	return roleObservation{}
}
