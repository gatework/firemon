package netconnector

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/gatework/firemon"
	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"
)

// ReadWithRole reads a configuration and its HA role on one managed device
// session. An unsuccessful role probe leaves the role unknown.
func (c *RoleConfigurations) ReadWithRole(ctx context.Context, d device.Device, command string, interpret func(string, string) firemon.HARole) (archive.Observation, firemon.HARole, time.Time, error) {
	profile := c.profile
	member, found := c.Inventory.ByAddr(d.Mgmt)
	if !found || member.ID != d.ID || member.Platform != d.Platform || member.Labels["view"] != d.Labels["view"] {
		err := failure.New(failure.CodeInvalid, "netconnector: read device configuration and HA role").Because("member_outside_inventory_view")
		return archive.Observation{}, firemon.HARoleUnknown, time.Time{}, err
	}
	v, supported := FirewallVendor(member.Platform)
	if !supported {
		return archive.Observation{}, firemon.HARoleUnknown, time.Time{}, ErrUnsupportedVendor
	}
	a, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		return archive.Observation{}, firemon.HARoleUnknown, time.Time{}, err
	}
	var role roleObservation
	obs, err := a.ObserveSession(ctx, member, member.Labels["view"], cache.ModeLive, profile.ConfigTTL, func(ctx context.Context) (archive.ReadResult, error) {
		dialer, err := ncboot.FromEnvironment(ctx, c.env, profile)
		if err != nil {
			return archive.ReadResult{}, err
		}
		var result archive.ReadResult
		opErr, closeErr := dialer.Open(ctx, member, func(ctx context.Context, s *connector.Session) error {
			var err error
			result.Text, err = readConfig(ctx, s, v)
			if err == nil {
				result.ObservedAt = time.Now().UTC()
				role = observeRole(ctx, s, command, interpret)
			}
			return err
		})
		result.CloseErr = closeErr
		return result, opErr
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

func observeRole(ctx context.Context, s *connector.Session, command string, interpret func(string, string) firemon.HARole) roleObservation {
	if err := ctx.Err(); err != nil {
		return roleObservation{err: err}
	}
	if interpret == nil {
		state, err := latestLoginState(s)
		if err != nil {
			return roleObservation{err: err}
		}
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
	if role == firemon.HARoleActive || role == firemon.HARoleStandby {
		return roleObservation{role: role, at: time.Now().UTC()}
	}
	return roleObservation{}
}
