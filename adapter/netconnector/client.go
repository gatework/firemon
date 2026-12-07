package netconnector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/transport"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"

	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/secret"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/hits"
)

// ErrUnsupportedVendor reports a vendor without a net-connector platform.
var ErrUnsupportedVendor = errors.New("netconnector: unsupported vendor")

// ErrHitsDrift reports that the device configuration changed while reading its counters.
var ErrHitsDrift = errors.New("netconnector: configuration changed during hit collection")

// CommitCommand ends a PAN-OS deployment: the set commands before it are
// collected and committed as one candidate batch.
const CommitCommand = "commit"

// ParseFunc converts running-configuration text.
type ParseFunc func(text string) (*firemon.Config, error)

// ContextParser parses within the device operation's deadline. Its vendor,
// time zone and predefined service book are fixed for that operation.
type ContextParser func(ctx context.Context, text string) (*firemon.Config, error)

func (f ParseFunc) contextual() ContextParser {
	if f == nil {
		return nil
	}
	return func(ctx context.Context, raw string) (*firemon.Config, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("netconnector: parse configuration: %w", err)
		}
		cfg, err := f(raw)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("netconnector: parse configuration: %w", err)
		}
		return cfg, nil
	}
}

// Client talks to one device.
type Client struct {
	d           *connector.Dialer
	dev         device.Device
	vendor      firemon.Vendor
	parse       ContextParser
	roleCommand string
	readRole    func(string, string) firemon.HARole
}

// SSHConfig contains the SSH settings accepted by the operator interface.
type SSHConfig struct {
	SSH                                      nboot.SSHSettings
	Recorder                                 *record.Recorder
	Host, Username, Password, EnablePassword string
	IdentityFile, KeyPassphrase              string
	Port                                     int
	KnownHosts                               string
	CommandTimeout                           time.Duration
	// HAStateCommand and HARole interpret runtime observations for this device.
	HAStateCommand string
	HARole         func(string, string) firemon.HARole
}

// SetRecorderFromEnv resolves application recording settings for live SSH.
func (s *SSHConfig) SetRecorderFromEnv(environ map[string]string) error {
	if s.Recorder != nil {
		return nil
	}
	r, err := connector.RecorderFromEnv(environ)
	if err == nil {
		s.Recorder = r
	}
	return err
}

// NewSSH returns a client using SSH and the supplied device credentials.
// Host keys are checked strictly against KnownHosts (default
// ~/.ssh/known_hosts).
func NewSSH(vendor firemon.Vendor, s SSHConfig, parse ParseFunc) (*Client, error) {
	return NewSSHWithParser(vendor, s, parse.contextual())
}

// NewSSHWithParser passes the live operation context to the configuration parser.
func NewSSHWithParser(vendor firemon.Vendor, s SSHConfig, parse ContextParser) (*Client, error) {
	sd, err := ssh.New(ssh.Options{KnownHosts: s.KnownHosts, HostKeys: ssh.Strict, Jump: s.SSH.Jump, Timeout: s.SSH.LoginTimeout, Legacy: s.SSH.Legacy})
	if err != nil {
		return nil, fmt.Errorf("netconnector: %w", err)
	}
	creds := credential.Static{IdentityFile: s.IdentityFile, KeyPassphrase: secret.New(s.KeyPassphrase), Username: s.Username, Password: secret.New(s.Password), EnablePassword: secret.New(s.EnablePassword)}
	c, err := newClient(vendor, s.Host, transport.Retrying{Dialer: sd, Retries: s.SSH.ConnectRetries}, creds, s.Port, s.CommandTimeout, parse, s.Recorder)
	if err != nil {
		return nil, err
	}
	c.roleCommand, c.readRole = s.HAStateCommand, s.HARole
	return c, nil
}

// New returns a client for the device at host, reached through t. parse
// converts the running configuration of vendor.
func New(vendor firemon.Vendor, host string, t transport.Dialer, creds credential.Provider, port int, timeout time.Duration, parse ParseFunc) (*Client, error) {
	return NewWithParser(vendor, host, t, creds, port, timeout, parse.contextual())
}

// NewWithParser constructs a transport client whose parser can stop during a read.
func NewWithParser(vendor firemon.Vendor, host string, t transport.Dialer, creds credential.Provider, port int, timeout time.Duration, parse ContextParser) (*Client, error) {
	return newClient(vendor, host, t, creds, port, timeout, parse, nil)
}

func newClient(vendor firemon.Vendor, host string, t transport.Dialer, creds credential.Provider, port int, timeout time.Duration, parse ContextParser, recorder *record.Recorder) (*Client, error) {
	dev, err := Target(vendor, host)
	if err != nil {
		return nil, err
	}
	d, err := connector.NewDialer(connector.Options{Identity: connector.IdentityEnforce, Recorder: recorder, Registry: vendors.Builtin(), Credentials: creds, Transport: t, Port: port, Timeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("netconnector: %w", err)
	}
	return &Client{d: d, dev: dev, vendor: vendor, parse: parse}, nil
}

// Target returns the physical device identity used by collection, review and deployment.
func Target(vendor firemon.Vendor, host string) (device.Device, error) {
	platform := vendor.PlatformKey()
	if platform == "" {
		return device.Device{}, ErrUnsupportedVendor
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return device.Device{}, fmt.Errorf("netconnector: device address %q: %w", host, err)
	}
	return device.Device{ID: firemon.ManagementID(addr), Mgmt: addr.Unmap(), Platform: platform}, nil
}

// Device returns the identity of the target.
func (c *Client) Device() device.Device { return c.dev.Clone() }

// Show runs one read-only command and returns its output. It is meant for
// display commands such as rule hit counters; it never enters
// configuration mode.
func (c *Client) Show(ctx context.Context, command string) (string, error) {
	var out string
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		var err error
		out, err = s.Show(ctx, command)
		return err
	})
	return out, err
}

// ReadHits reads counters between two configuration observations on one
// connection. The observed policy namespace determines the command and parser.
// Only a stable configuration can identify the observed rules.
func (c *Client) ReadHits(ctx context.Context, command func(virtualSystem string) (string, error), parse func(virtualSystem, output string) (hits.Snapshot, error)) (hits.Snapshot, error) {
	if c.parse == nil || parse == nil || command == nil {
		return hits.Snapshot{}, errors.New("netconnector: configuration and counter parsers required")
	}
	var snap hits.Snapshot
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		capture := &session{s: s, vendor: c.vendor, parse: c.parse}
		before, err := capture.Read(ctx)
		if err != nil {
			return err
		}
		line, err := command(before.VirtualSystem())
		if err != nil {
			return err
		}
		out, err := s.Show(ctx, line)
		if err != nil {
			return err
		}
		snap, err = parse(before.VirtualSystem(), out)
		if err != nil {
			return err
		}
		after, err := capture.Read(ctx)
		if err != nil {
			return err
		}
		if after.Fingerprint() != before.Fingerprint() {
			return ErrHitsDrift
		}
		snap.Host, snap.Vendor, snap.Fingerprint = c.dev.Mgmt.String(), c.vendor, before.Fingerprint()
		return nil
	})
	if err != nil {
		return hits.Snapshot{}, err
	}
	return snap, nil
}

// RunningConfig returns the device's running configuration text. On PAN-OS
// the software version from "show system info" is put at its head.
func (c *Client) RunningConfig(ctx context.Context) (string, error) {
	var text string
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		var err error
		text, err = readConfig(ctx, s, c.vendor)
		return err
	})
	return text, err
}

// RunningConfigWithRole reads the running configuration and the current HA
// role on one connection. A role error leaves a successful configuration read
// available, with an unknown role and no role observation time.
func (c *Client) RunningConfigWithRole(ctx context.Context) (string, firemon.HARole, time.Time, error) {
	var text string
	var observation roleObservation
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		var err error
		text, err = readConfig(ctx, s, c.vendor)
		if err == nil {
			observation = observeRole(ctx, s, c.roleCommand, c.readRole)
		}
		return err
	})
	return text, observation.role, observation.at, errors.Join(err, observation.err)
}

type configSource interface {
	Config(ctx context.Context) (string, error)
	Show(ctx context.Context, command string) (string, error)
}

// readConfig supplies the same version-bearing configuration during collection,
// precheck and readback. A missing version never substitutes for a known one.
func readConfig(ctx context.Context, s configSource, vendor firemon.Vendor) (string, error) {
	text, err := s.Config(ctx)
	if err != nil {
		return "", err
	}
	if vendor == firemon.VendorPaloAlto {
		if info, err := s.Show(ctx, "show system info"); err == nil {
			text = WithVersion(text, info)
		}
	}
	return text, nil
}

// WithVersion puts the sw-version line of "show system info" output at
// the head of a PAN-OS set configuration, where the parser reads it; text
// is unchanged when info has none.
func WithVersion(text, info string) string {
	for line := range strings.SplitSeq(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "sw-version:"); ok && strings.TrimSpace(v) != "" {
			return "sw-version: " + strings.TrimSpace(v) + "\n" + text
		}
	}
	return text
}

// Open lends one session for a deployment and reports the operation and
// close errors separately, as apply.Settle needs.
func (c *Client) Open(ctx context.Context, run func(context.Context, deploy.Session) error) (opErr, closeErr error) {
	return c.OpenTarget(c.dev)(ctx, run)
}

// OpenTarget uses the inventory identity for login checks and authorization.
func (c *Client) OpenTarget(target device.Device) deploy.Opener {
	target = target.Clone()
	return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
		if target.Mgmt.Unmap() != c.dev.Mgmt || target.Platform != c.dev.Platform {
			return errors.New("netconnector: reviewed target differs from endpoint"), nil
		}
		return c.d.Open(ctx, target, func(ctx context.Context, s *connector.Session) error {
			return run(ctx, &session{s: s, vendor: c.vendor, parse: c.parse, roleCommand: c.roleCommand, readRole: c.readRole})
		})
	}
}

func (c *Client) with(ctx context.Context, run func(context.Context, *connector.Session) error) error {
	opErr, closeErr := c.d.Open(ctx, c.dev, run)
	return errors.Join(opErr, closeErr)
}

// session adapts one connector session to apply.Session.
type session struct {
	s           *connector.Session
	vendor      firemon.Vendor
	parse       ContextParser
	roleCommand string
	readRole    func(string, string) firemon.HARole
	raw         string
	firewall    *firemon.Firewall
	observedAt  time.Time
}

// Read observes the device on every call. Identical bytes on this session
// share the immutable model while retaining the new observation time.
func (s *session) Read(ctx context.Context) (*firemon.Firewall, error) {
	if s.parse == nil {
		return nil, errors.New("netconnector: configuration parser required")
	}
	text, err := readConfig(ctx, s.s, s.vendor)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("netconnector: observing running configuration: %w", err)
	}
	at := time.Now().UTC()
	if s.firewall != nil && s.raw == text {
		s.observedAt = at
		return s.firewall, nil
	}
	cfg, err := s.parse(ctx, text)
	if err != nil {
		return nil, err
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		return nil, err
	}
	if fw.Vendor() != s.vendor {
		return nil, errors.New("netconnector: configuration vendor differs from the target")
	}
	s.raw, s.firewall, s.observedAt = text, fw, at
	return fw, nil
}

// Write sends a running-configuration command. Candidate changes require the full batch.
func (s *session) Write(ctx context.Context, cmd change.Command) error {
	if s.vendor == firemon.VendorPaloAlto {
		return failure.New(failure.CodeInvalid, "netconnector: candidate batch required")
	}
	return s.s.Write(ctx, cmd)
}

// Commit refuses a candidate submission through the current connector. The
// PAN-OS driver's guarded read detects pending edits at read time, but its
// commit procedure has no device-native configuration or commit lock.
func (s *session) Commit(ctx context.Context, body []string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("netconnector: candidate commit: %w", err)
	}
	if s.vendor != firemon.VendorPaloAlto || len(body) == 0 {
		return failure.New(failure.CodeInvalid, "netconnector: invalid candidate batch")
	}
	return failure.Wrap(failure.CodeUnsupported, "netconnector: candidate commit", deploy.ErrCandidateIsolation).Because("candidate_isolation_unavailable")
}

// Device returns the target to which this connection was opened.
func (s *session) Device() device.Device { return s.s.Device() }

// Role observes the HA state on the same session that will write.
func (s *session) Role(ctx context.Context) (firemon.HARole, error) {
	state, err := latestLoginState(s.s)
	if err != nil {
		return firemon.HARoleUnknown, err
	}
	if !state.Writable {
		role := firemon.HARoleUnknown
		if s.readRole != nil {
			role = s.readRole(s.s.Prompt(), "")
		}
		return role, failure.New(failure.CodeUnsupported, "netconnector: deploy").Because("ha_" + state.Role)
	}
	observation := observeRole(ctx, s.s, s.roleCommand, s.readRole)
	return observation.role, observation.err
}

// Save persists a running configuration after an exact readback.
func (s *session) Save(ctx context.Context) error { return s.s.Save(ctx) }

// CommitState describes the platform transaction mode and records whether a
// candidate submission reached the device. The current connector cannot
// acquire PAN-OS candidate isolation, so no commit is attempted.
func (s *session) CommitState() (bool, bool, bool) {
	return s.vendor == firemon.VendorPaloAlto, false, false
}

// Readback returns the last configuration read on this connection.
func (s *session) Readback() (*firemon.Firewall, string, time.Time) {
	return s.firewall, s.raw, s.observedAt
}

func latestLoginState(s *connector.Session) (driver.LoginState, error) {
	state := s.State()
	// Keep the driver's login guard, and check the latest read's prompt for
	// a member that subsequently lost its writable role.
	if inspector, ok := driver.As[driver.LoginInspector](s.Driver()); state.Writable && ok {
		return inspector.AfterLogin("", s.Prompt())
	}
	return state, nil
}
