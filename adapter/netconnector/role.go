package netconnector

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/archive"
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
	Text     string `json:"-"`
	Started  time.Time
	Received time.Time
	Err      error `json:"-"`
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

// SessionEvidence reports optional probes separately from configuration failures.
type SessionEvidence struct {
	Role       firemon.HARole
	ObservedAt time.Time
	HAIssue    failure.Code
	DNS        DNSCapture
}

func probeSession(ctx context.Context, s roleSource, v firemon.Vendor, command string, interpret func(string, string) firemon.HARole, withDNS bool) SessionEvidence {
	role := observeRole(ctx, s, command, interpret)
	probes := SessionEvidence{Role: role.role, ObservedAt: role.at, HAIssue: failure.Primary(role.err)}
	if withDNS {
		probes.DNS.read(ctx, s, v)
	}
	return probes
}

// ReadWithEvidence reads the version-bearing configuration, runtime HA
// role and optionally the FQDN table on the same managed device session.
func (c *RoleConfigurations) ReadWithEvidence(ctx context.Context, d device.Device, command string, interpret func(string, string) firemon.HARole, withDNS bool) (archive.Observation, SessionEvidence, error) {
	v, supported := FirewallVendor(d.Platform)
	if !supported {
		return archive.Observation{}, SessionEvidence{}, ErrUnsupportedVendor
	}
	var probes SessionEvidence
	obs, err := c.source.ReadAnnotated(ctx, d, func(ctx context.Context, session ops.Session, text string) (string, error) {
		s, ok := session.(roleSource)
		if !ok {
			return "", failure.New(failure.CodeUnsupported, "netconnector: read HA role").Because("role_source_unavailable")
		}
		text, err := annotateVersion(ctx, s, v, text)
		if err == nil {
			probes = probeSession(ctx, s, v, command, interpret, withDNS)
		}
		return text, err
	})
	if err = errors.Join(err, ctx.Err()); err != nil {
		obs.Text = ""
		return obs, SessionEvidence{}, err
	}
	return obs, probes, nil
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
