package netconnector

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
)

type configProbe struct {
	reads   int
	command string
	fail    bool
	cancel  context.CancelFunc
}

func (p *configProbe) Config(context.Context) (string, error) {
	p.reads++
	return "config", nil
}

func (p *configProbe) Show(_ context.Context, command string) (string, error) {
	p.command = command
	if p.cancel != nil {
		p.cancel()
	}
	if p.fail {
		return "", errors.New("probe unavailable")
	}
	return "sw-version: 10.2.4", nil
}

func TestCounterReadRejectsNonDevicePlatforms(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"", "aliyun-cloudfw", "unknown"} {
		_, _, err := ReadCounterOutput(t.Context(), bootstrap.Env{}, bootstrap.Environment{}, nil, device.Device{Platform: key}, cache.ModeLive, "fixture")
		if !errors.Is(err, ErrUnsupportedVendor) {
			t.Fatalf("unsupported counter platform %q: %v", key, err)
		}
	}
}

func TestReadConfigCanceledProbe(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := &configProbe{fail: true, cancel: cancel}
	if got, err := readConfig(ctx, probe, firemon.VendorPaloAlto); !errors.Is(err, context.Canceled) || got != "" {
		t.Fatalf("canceled version probe returned %q, %v", got, err)
	}
}

func TestReadConfigRejectsNonDeviceVendors(t *testing.T) {
	t.Parallel()
	for _, vendor := range []firemon.Vendor{firemon.VendorUnset, firemon.VendorAliyunCloudFW, firemon.Vendor(255)} {
		var probe configProbe
		if _, err := readConfig(t.Context(), &probe, vendor); !errors.Is(err, ErrUnsupportedVendor) || probe.reads != 0 {
			t.Errorf("%s: unsupported read reached the device: %d reads, %v", vendor, probe.reads, err)
		}
		s := session{vendor: vendor}
		_, lockErr := s.LockCandidate(t.Context(), change.Commands("fixture"))
		for _, err := range []error{
			s.Write(t.Context(), change.Command{Text: "fixture"}),
			lockErr,
			s.Save(t.Context()),
		} {
			if !errors.Is(err, ErrUnsupportedVendor) {
				t.Errorf("%s write did not reject unsupported vendor: %v", vendor, err)
			}
		}
		if _, err := NewSSHWithParser(vendor, SSHConfig{Host: "192.0.2.1", KnownHosts: "missing"}, nil); !errors.Is(err, ErrUnsupportedVendor) {
			t.Errorf("%s reached ssh setup: %v", vendor, err)
		}
	}
}

func TestReadConfigVersionProbe(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		vendor                  firemon.Vendor
		fail                    bool
		wantCommand, wantConfig string
	}{
		{"running configuration", firemon.VendorHillstone, false, "", "config"},
		{"version available", firemon.VendorPaloAlto, false, "show system info", "sw-version: 10.2.4\nconfig"},
		{"optional version unavailable", firemon.VendorPaloAlto, true, "show system info", "config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			probe := &configProbe{fail: tc.fail}
			got, err := readConfig(t.Context(), probe, tc.vendor)
			if err != nil || probe.command != tc.wantCommand || got != tc.wantConfig || probe.reads != 1 {
				t.Fatalf("read %q through %+v: %v", got, probe, err)
			}
		})
	}
}
