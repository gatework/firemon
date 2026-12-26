package netconnector

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/firemon"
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

// ReadWithRole reads a configuration and its HA role on one managed device
// session. An unsuccessful role probe leaves the role unknown.
func (c *RoleConfigurations) ReadWithRole(ctx context.Context, d device.Device, command string, interpret func(string, string) firemon.HARole) (archive.Observation, firemon.HARole, time.Time, error) {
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
