package netconnector

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/vendors/paloalto"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/collection"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
)

type firewallSession struct {
	ops.Session
	device   device.Device
	commands []string
	writable bool
	roleErr  error
}

func (s *firewallSession) ConfigCapture(context.Context) (string, capture.Capture, error) {
	s.commands = append(s.commands, "configuration")
	out := capture.Output{Command: "configuration", Raw: "config", RecordedAt: time.Now().UTC()}
	return out.Raw, capture.Capture{Host: s.device.Mgmt, Outputs: []capture.Output{out}}, nil
}

func (s *firewallSession) Show(_ context.Context, command string) (string, error) {
	s.commands = append(s.commands, command)
	if command == paloalto.HAStateCommand {
		return "Local Information:\n State: active", s.roleErr
	}
	return "sw-version: 10.2.4", nil
}

func (*firewallSession) Prompt() string { return "" }

func (s *firewallSession) State() driver.LoginState { return driver.LoginState{Writable: s.writable} }

type firewallPort struct {
	session *firewallSession
	opens   int
}

func (*firewallPort) CanConnect(context.Context, device.Device) bool { return true }

func (p *firewallPort) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (error, error) {
	p.opens++
	p.session.device = d
	return run(ctx, p.session), nil
}

func TestReadWithRoleArchivesVersionFromSameSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		writable bool
		roleErr  error
		want     firemon.HARole
	}{
		{"active", true, nil, firemon.HARoleActive},
		{"lost write access", false, nil, firemon.HARoleUnknown},
		{"role unavailable", true, failure.New(failure.CodeRejected, "role"), firemon.HARoleUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			profile := bootstrap.Environment{Inventory: filepath.Join(root, "devices.yml"), CacheDir: root, ConfigTTL: time.Hour}
			devices := "devices: [{id: fw1, mgmt: 192.0.2.1, platform: " + firemon.VendorPaloAlto.PlatformKey() + "}]\n"
			if err := os.WriteFile(profile.Inventory, []byte(devices), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			port := &firewallPort{session: &firewallSession{writable: tc.writable, roleErr: tc.roleErr}}
			source, err := collection.OpenConfigurations(ctx, bootstrap.Env{Home: root}, profile, port)
			if err != nil {
				t.Fatal(err)
			}
			c := &RoleConfigurations{source: source}
			d := c.Inventory().All()[0]
			obs, role, when, err := c.ReadWithRole(ctx, d, paloalto.HAStateCommand, paloalto.HARole)
			if err != nil || role != tc.want || when.IsZero() != (tc.want == firemon.HARoleUnknown) {
				t.Fatalf("role=%s observed=%v err=%v", role, when, err)
			}
			version, _ := platform.VersionProbe(firemon.VendorPaloAlto)
			want := []string{"configuration", version, paloalto.HAStateCommand}
			if !slices.Equal(port.session.commands, want) || port.opens != 1 {
				t.Fatalf("unexpected command sequence: %v on %d sessions", port.session.commands, port.opens)
			}
			stored, err := c.Read(ctx, d, cache.ModeOffline)
			if err != nil || stored.Text != "sw-version: 10.2.4\nconfig" || obs.Digest != stored.Digest || port.opens != 1 {
				t.Fatalf("version-bearing configuration was not archived: %v", err)
			}
		})
	}
}
